use crate::{
    AbuseAction, AbuseCase, AbuseChallenge, AbuseChallengeOutcome, AccessPolicy, AccountCredit,
    AccountCreditDebit, AccountCreditEvent, AccountCreditTopup, AgentConversation,
    AgentConversationFilter, AgentConversationOverview, AgentMessage, App, AppBackupState,
    AppCluster, AppDeployment, AppDeploymentBackup, AppDeploymentFilter, AppDeploymentServiceUsage,
    AppDeploymentVolumeUsage, AppTag, AsnSubscription, AsnSubscriptionStatus, AuditEntry,
    AuditFilter, AvailableIpSpace, BulkMessageTarget, Company, DbError, DbResult, Discount,
    DiscountRedemption, DiscountRedemptionWithCode, DnsServer, EncryptedString, IntervalType,
    IpOrder, IpOrderAudit, IpOrderRange, IpOrderState, IpProvider, IpProviderRegion, IpRange,
    IpRangeSubscription, IpSpacePricing, LNVpsDbBase, LineItemType, MarketplaceNode,
    MarketplaceNodeHealth, MarketplaceNodeStatus, MarketplaceOperator, NewAgentMessage,
    NewAuditEntry, OnchainAddressOwner, OnchainAddressOwnerStatus, PaymentMethod,
    PaymentMethodConfig, PaymentType, Referral, ReferralCostUsage, ReferralPayout, Region,
    RegionStats, Router, RouterBgpRoute, RouterBgpSession, RouterTunnel, RouterTunnelKind,
    RouterTunnelTraffic, ScrupleAddress, ScrupleDeposit, ScrupleDepositStatus, ScrupleQuote,
    ScrupleWallet, Subscription, SubscriptionLineItem, SubscriptionPayment,
    SubscriptionPaymentWithCompany, SwapOrderClient, Tunnel, TunnelPool, TunnelRoute, User,
    UserPaymentMethod, UserSshKey, Vm, VmAddon, VmAddonKind, VmAddonPrice, VmCostPlan,
    VmCustomPricing, VmCustomPricingDisk, VmCustomTemplate, VmExtraAllowedIp, VmFirewallPolicy,
    VmFirewallRule, VmHistory, VmHost, VmHostDisk, VmIpAssignment, VmIpWait, VmMigration,
    VmOsImage, VmTemplate, VmTrafficDaily, VmTrafficSample, VmTrafficTotal, VpnDevice,
    VpnPeerTemplate, VpnService, VpnSubscription, WebauthnCredential,
};
#[cfg(feature = "admin")]
use crate::{AdminDb, AdminRole, AdminRoleAssignment, AdminVmHost};
#[cfg(feature = "nostr-domain")]
use crate::{LNVPSNostrDb, NostrDomain, NostrDomainHandle};
use anyhow::{Result, anyhow};
use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use sqlx::{Executor, MySqlPool, QueryBuilder, Row};
use std::time::Duration;
use try_procedure::{OpError, RetryPolicy, retry_async};

/// Conversation row plus its message counters, shared by the by-id read and the
/// listing so the two can never drift in what they report.
///
/// The counters come from a grouped subquery rather than a correlated one so a
/// page costs a single aggregate pass instead of one per row.
const AGENT_CONVERSATION_OVERVIEW_SELECT: &str = r#"select c.*,
          cast(coalesce(m.message_count, 0) as unsigned) as message_count,
          m.last_message_at
     from agent_conversation c
     left join (
         select conversation_id,
                count(*) as message_count,
                max(created) as last_message_at
           from agent_message
          group by conversation_id
     ) m on m.conversation_id = c.id"#;

const REFERRAL_USAGE_SELECT: &str = r#"SELECT v.id as vm_id,
           v.user_id,
           v.ref_code,
           sp.created,
           sp.amount,
           CAST(COALESCE((
               SELECT SUM(rf.amount) FROM subscription_payment rf
                WHERE rf.refunded_payment_id = sp.payment_id
                  AND rf.payment_type = 3
                  AND rf.is_paid = 1
           ), 0) AS UNSIGNED) AS refunded,
           sp.currency,
           sp.rate,
           c.base_currency,
           COALESCE(r.referral_rate, c.referral_rate) AS effective_rate"#;

const REFERRAL_USAGE_FROM: &str = r#"FROM vm v
     JOIN (
         SELECT v2.id as vm_id, sp2.id as payment_id, sp2.currency, sp2.amount, sp2.created, sp2.rate,
                ROW_NUMBER() OVER (PARTITION BY v2.id ORDER BY sp2.created ASC) AS rn
         FROM subscription_payment sp2
         JOIN subscription_line_item sli2 ON sli2.subscription_id = sp2.subscription_id
             AND sli2.subscription_type = 3
         JOIN vm v2 ON v2.subscription_line_item_id = sli2.id
         WHERE sp2.is_paid = 1
           AND sp2.payment_type <> 3
     ) sp ON v.id = sp.vm_id AND sp.rn = 1
     JOIN vm_host vh ON v.host_id = vh.id
     JOIN region vhr ON vh.region_id = vhr.id
     JOIN company c ON vhr.company_id = c.id
     LEFT JOIN referral r ON r.code = v.ref_code
     WHERE (r.user_id IS NULL OR r.user_id <> v.user_id)"#;

#[derive(Clone)]
pub struct LNVpsDbMysql {
    db: MySqlPool,
}

async fn lock_account_credit(
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    user_id: u64,
    currency: &str,
) -> DbResult<u64> {
    let existing: Option<u64> = sqlx::query_scalar(
        "SELECT balance FROM account_credit WHERE user_id = ? AND currency = ? FOR UPDATE",
    )
    .bind(user_id)
    .bind(currency)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(balance) = existing {
        return Ok(balance);
    }
    sqlx::query(
        "INSERT INTO account_credit (user_id, balance, currency, auto_apply) \
         SELECT ?, 0, ?, COALESCE(MAX(auto_apply), 0) FROM account_credit WHERE user_id = ? \
         ON DUPLICATE KEY UPDATE user_id = user_id",
    )
    .bind(user_id)
    .bind(currency)
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    Ok(sqlx::query_scalar(
        "SELECT balance FROM account_credit WHERE user_id = ? AND currency = ? FOR UPDATE",
    )
    .bind(user_id)
    .bind(currency)
    .fetch_one(&mut **tx)
    .await?)
}

async fn insert_subscription_payment_with<'e, E: sqlx::MySqlExecutor<'e>>(
    ex: E,
    payment: &SubscriptionPayment,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO subscription_payment (id, subscription_id, user_id, created, expires, amount, currency, payment_method, payment_type, external_data, external_id, is_paid, rate, tax, processing_fee, time_value, metadata, paid_at, tax_rate, tax_country_code, tax_treatment, tax_evidence, tax_breakdown, refunded_payment_id, renewal_source, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )
    .bind(&payment.id)
    .bind(payment.subscription_id)
    .bind(payment.user_id)
    .bind(payment.created)
    .bind(payment.expires)
    .bind(payment.amount)
    .bind(&payment.currency)
    .bind(payment.payment_method)
    .bind(payment.payment_type)
    .bind(&payment.external_data)
    .bind(&payment.external_id)
    .bind(payment.is_paid)
    .bind(payment.rate)
    .bind(payment.tax)
    .bind(payment.processing_fee)
    .bind(payment.time_value)
    .bind(&payment.metadata)
    .bind(payment.paid_at)
    .bind(payment.tax_rate)
    .bind(&payment.tax_country_code)
    .bind(&payment.tax_treatment)
    .bind(&payment.tax_evidence)
    .bind(&payment.tax_breakdown)
    .bind(&payment.refunded_payment_id)
    .bind(payment.renewal_source)
    .bind(payment.status)
    .execute(ex)
    .await?;

    Ok(())
}

async fn record_onchain_address_owners(
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    subscription_id: u64,
    vm_id: Option<u64>,
) -> Result<()> {
    let payments: Vec<SubscriptionPayment> = sqlx::query_as(
        "SELECT * FROM subscription_payment WHERE subscription_id = ? AND payment_method IN (?, ?, ?)",
    )
    .bind(subscription_id)
    .bind(PaymentMethod::OnChain as u16)
    .bind(PaymentMethod::FixedFloat as u16)
    .bind(PaymentMethod::Scruple as u16)
    .fetch_all(&mut **tx)
    .await?;
    let (unpaid, paid): (Vec<_>, Vec<_>) = payments.into_iter().partition(|p| !p.is_paid);
    for p in unpaid.iter().chain(paid.iter()) {
        let Some(address) = p.onchain_receive_address() else {
            continue;
        };
        let covered: Option<u64> = sqlx::query_scalar(
            "SELECT payment_amount FROM account_credit_debit WHERE subscription_payment_id = ?",
        )
        .bind(&p.id)
        .fetch_optional(&mut **tx)
        .await?;
        sqlx::query(
            "INSERT INTO onchain_address_owner \
             (address, address_hash, user_id, subscription_id, payment_id, vm_id, expires, currency, amount, payment_method) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE id = id",
        )
        .bind(EncryptedString::new(address.clone()))
        .bind(crate::onchain_address_hash(&address))
        .bind(p.user_id)
        .bind(p.subscription_id)
        .bind(&p.id)
        .bind(vm_id)
        .bind(p.expires)
        .bind(&p.currency)
        .bind(
            (!p.is_paid)
                .then(|| {
                    (p.amount + p.tax + p.processing_fee)
                        .saturating_sub(covered.unwrap_or(0))
                        .div_ceil(1000)
                        * 1000
                }),
        )
        .bind(match p.payment_method {
            PaymentMethod::Scruple => PaymentMethod::Scruple,
            _ => PaymentMethod::OnChain,
        })
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

async fn account_credit_reserved<'e, E: sqlx::MySqlExecutor<'e>>(
    ex: E,
    user_id: u64,
    currency: &str,
    exclude: Option<u64>,
) -> DbResult<u64> {
    Ok(sqlx::query_scalar(
        "SELECT CAST(COALESCE(SUM(amount), 0) AS UNSIGNED) FROM account_credit_debit \
         WHERE user_id = ? AND currency = ? AND settled = 0 AND expires > NOW() AND id <> ?",
    )
    .bind(user_id)
    .bind(currency)
    .bind(exclude.unwrap_or(0))
    .fetch_one(ex)
    .await?)
}

fn is_lock_conflict(e: &DbError) -> bool {
    const DEADLOCK: u16 = 1213;
    const LOCK_WAIT_TIMEOUT: u16 = 1205;
    const RECORD_CHANGED: u16 = 1020;
    let DbError::SqlxError(sqlx::Error::Database(e)) = e else {
        return false;
    };
    e.try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
        .is_some_and(|e| [DEADLOCK, LOCK_WAIT_TIMEOUT, RECORD_CHANGED].contains(&e.number()))
}

impl LNVpsDbMysql {
    pub async fn new(conn: &str) -> DbResult<Self> {
        let db = MySqlPool::connect(conn).await?;
        Ok(Self { db })
    }

    pub async fn execute(&self, sql: &str) -> DbResult<()> {
        let mut conn = self.db.acquire().await?;
        conn.execute(sql).await?;
        Ok(())
    }

    async fn try_settle_payment(
        &self,
        payment: &SubscriptionPayment,
        options: crate::SettleOptions,
    ) -> DbResult<crate::Settlement> {
        let held: Vec<(u64, u64, String)> = sqlx::query_as(
            "SELECT id, user_id, currency FROM account_credit_debit \
             WHERE subscription_payment_id = ? AND settled = 0",
        )
        .bind(&payment.id)
        .fetch_all(&self.db)
        .await?;
        let mut tx = self.db.begin().await?;
        let mut balances = std::collections::BTreeMap::new();
        if !held.is_empty() {
            let mut owners: Vec<(u64, String)> =
                held.iter().map(|(_, u, c)| (*u, c.clone())).collect();
            owners.push((payment.user_id, payment.currency.clone()));
            owners.sort();
            owners.dedup();
            for (user_id, currency) in owners {
                let balance = lock_account_credit(&mut tx, user_id, &currency).await?;
                balances.insert((user_id, currency), balance);
            }
        }
        let expires: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT expires FROM subscription WHERE id = ? FOR UPDATE")
                .bind(payment.subscription_id)
                .fetch_optional(&mut *tx)
                .await?
                .flatten();
        sqlx::query(
            "SELECT id FROM vm WHERE subscription_line_item_id IN \
             (SELECT id FROM subscription_line_item WHERE subscription_id = ?) FOR UPDATE",
        )
        .bind(payment.subscription_id)
        .fetch_all(&mut *tx)
        .await?;

        // Mark payment as paid. The `AND is_paid = 0` guard makes this idempotent:
        // duplicate webhook deliveries / replayed settle events affect 0 rows and
        // are skipped below, so the subscription expiry is never extended twice.
        let paid = sqlx::query(
            "UPDATE subscription_payment SET is_paid = 1, external_data = ?, paid_at = NOW() WHERE id = ? AND is_paid = 0 AND status <> ?",
        )
        .bind(&payment.external_data)
        .bind(&payment.id)
        .bind(crate::PaymentStatus::Credited)
        .execute(tx.as_mut())
        .await?;

        if paid.rows_affected() == 0 {
            // Already paid (or unknown id) — nothing to extend, commit no-op.
            tx.commit().await?;
            return Ok(crate::Settlement::AlreadySettled);
        }

        let mut debits = Vec::new();
        for (id, _, _) in &held {
            let debit: Option<AccountCreditDebit> = sqlx::query_as(
                "SELECT * FROM account_credit_debit WHERE id = ? AND settled = 0 FOR UPDATE",
            )
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            debits.extend(debit.map(|d| {
                let held_amount = d.payment_amount;
                (d, held_amount)
            }));
        }
        for (debit, _) in &mut debits {
            let others =
                account_credit_reserved(&mut *tx, debit.user_id, &debit.currency, Some(debit.id))
                    .await?;
            let balance = balances[&(debit.user_id, debit.currency.clone())];
            debit.clamp_to(balance.saturating_sub(others));
        }
        let held_total: u64 = debits.iter().map(|(_, h)| h).sum();
        let spent_total: u64 = debits.iter().map(|(d, _)| d.payment_amount).sum();
        let settled = match crate::plan_settlement(
            payment,
            held_total,
            spent_total,
            expires,
            options,
        ) {
            crate::SettlementPlan::CreditCash(cash) => {
                sqlx::query(
                    "UPDATE subscription_payment SET is_paid = 0, paid_at = NULL, expires = NOW(), status = ? WHERE id = ?",
                )
                .bind(crate::PaymentStatus::Credited)
                .bind(&payment.id)
                .execute(&mut *tx)
                .await?;
                sqlx::query(
                    "DELETE FROM account_credit_debit WHERE subscription_payment_id = ? AND settled = 0",
                )
                .bind(&payment.id)
                .execute(&mut *tx)
                .await?;
                if cash > 0 {
                    lock_account_credit(&mut tx, payment.user_id, &payment.currency).await?;
                    sqlx::query(
                        "UPDATE account_credit SET balance = balance + ?, updated = NOW() \
                         WHERE user_id = ? AND currency = ?",
                    )
                    .bind(cash)
                    .bind(payment.user_id)
                    .bind(&payment.currency)
                    .execute(&mut *tx)
                    .await?;
                    sqlx::query(
                        "INSERT INTO account_credit_event \
                         (user_id, kind, amount, currency, subscription_payment_id, note) \
                         VALUES (?, 'topup', ?, ?, ?, 'Payment received for an order that was not applied')",
                    )
                    .bind(payment.user_id)
                    .bind(i64::try_from(cash).map_err(|e| anyhow!(e))?)
                    .bind(&payment.currency)
                    .bind(&payment.id)
                    .execute(&mut *tx)
                    .await?;
                }
                tx.commit().await?;
                log::warn!(
                    "Payment {} not applied: held credit covers {} of {} {}, credited {} received",
                    hex::encode(&payment.id),
                    spent_total,
                    held_total,
                    payment.currency,
                    cash
                );
                return Ok(crate::Settlement::Credited(cash));
            }
            crate::SettlementPlan::Apply(settled) => *settled,
        };
        for (debit, _) in &debits {
            sqlx::query(
                "UPDATE account_credit_debit \
                 SET settled = 1, settled_at = NOW(), amount = ?, payment_amount = ? WHERE id = ?",
            )
            .bind(debit.amount)
            .bind(debit.payment_amount)
            .bind(debit.id)
            .execute(&mut *tx)
            .await?;
            if debit.amount == 0 {
                continue;
            }
            sqlx::query(
                "UPDATE account_credit SET balance = balance - ?, updated = NOW() \
                 WHERE user_id = ? AND currency = ?",
            )
            .bind(debit.amount)
            .bind(debit.user_id)
            .bind(&debit.currency)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO account_credit_event \
                 (user_id, kind, amount, currency, subscription_payment_id) \
                 VALUES (?, 'spend', ?, ?, ?)",
            )
            .bind(debit.user_id)
            .bind(-i64::try_from(debit.amount).map_err(|e| anyhow!(e))?)
            .bind(&debit.currency)
            .bind(&payment.id)
            .execute(&mut *tx)
            .await?;
        }
        if spent_total < held_total {
            log::warn!(
                "Held credit on payment {} covers {} of {} {}, bill and time reduced",
                hex::encode(&payment.id),
                spent_total,
                held_total,
                payment.currency
            );
            sqlx::query(
                "UPDATE subscription_payment SET amount = ?, tax = ?, time_value = ?, tax_breakdown = ? WHERE id = ?",
            )
            .bind(settled.amount)
            .bind(settled.tax)
            .bind(settled.time_value)
            .bind(&settled.tax_breakdown)
            .bind(&payment.id)
            .execute(&mut *tx)
            .await?;
        }
        let payment = &settled;

        // Un-delete any VM linked to this subscription (e.g. auto-cleaned up before
        // payment arrived). This handles payment methods with longer timeouts.
        sqlx::query(
            "UPDATE vm SET user_data_cleared = user_data_cleared OR (deleted = 1 AND user_data IS NOT NULL), user_data = CASE WHEN deleted = 1 THEN NULL ELSE user_data END, deleted = 0 WHERE subscription_line_item_id IN (SELECT id FROM subscription_line_item WHERE subscription_id = ?)",
        )
        .bind(payment.subscription_id)
        .execute(tx.as_mut())
        .await?;

        // A subscription that bills nothing recurring has nothing to renew, so
        // it must never acquire an expiry. Without this branch a one-off
        // purchase (a marketplace node listing fee) would be given an expiry by
        // the code below, and `check_subscriptions` would then mail the customer
        // "your subscription will expire soon" for something they bought
        // outright.
        //
        // Deliberately narrow: it requires a setup fee *and* no recurring
        // amount, so it describes a one-off purchase and nothing else. A free or
        // fully-discounted recurring subscription has neither, and keeps today's
        // behaviour of expiring on schedule — a zero-amount VM must still lapse.
        // EXISTS rather than SUM: MySQL types SUM() as DECIMAL, which sqlx will
        // not decode into an integer, and the error would surface here — in the
        // statement that marks money as received — as every payment silently
        // failing to settle.
        let (has_recurring, has_setup): (i64, i64) = sqlx::query_as(
            "SELECT \
               EXISTS(SELECT 1 FROM subscription_line_item WHERE subscription_id = ? AND amount > 0), \
               EXISTS(SELECT 1 FROM subscription_line_item WHERE subscription_id = ? AND setup_amount > 0)",
        )
        .bind(payment.subscription_id)
        .bind(payment.subscription_id)
        .fetch_one(tx.as_mut())
        .await?;
        let one_off = has_recurring == 0 && has_setup == 1;

        if one_off {
            // Still activate it: the expiry UPDATE below is also what sets
            // `is_active` and `is_setup`, so skipping it wholesale would leave a
            // paid fee looking unpaid.
            sqlx::query("UPDATE subscription SET is_active = 1, is_setup = 1 WHERE id = ?")
                .bind(payment.subscription_id)
                .execute(tx.as_mut())
                .await?;
        } else if let Some(time_value) = payment.time_value {
            // Extend subscription.expires by explicit time_value seconds
            sqlx::query(
                "UPDATE subscription SET expires = DATE_ADD(GREATEST(COALESCE(expires, NOW()), NOW()), INTERVAL ? SECOND), is_active = 1, is_setup = 1 WHERE id = ?",
            )
            .bind(time_value)
            .bind(payment.subscription_id)
            .execute(tx.as_mut())
            .await?;
        } else {
            // Regular subscription path: read interval from the subscription itself
            let sub: Subscription = sqlx::query_as("SELECT * FROM subscription WHERE id = ?")
                .bind(payment.subscription_id)
                .fetch_one(tx.as_mut())
                .await?;
            let interval_sql = match sub.interval_type {
                IntervalType::Hour => "HOUR",
                IntervalType::Day => "DAY",
                IntervalType::Month => "MONTH",
                IntervalType::Year => "YEAR",
            };
            let sql = format!(
                "UPDATE subscription SET expires = DATE_ADD(GREATEST(COALESCE(expires, NOW()), NOW()), INTERVAL ? {}), is_active = 1, is_setup = 1 WHERE id = ?",
                interval_sql
            );
            sqlx::query(&sql)
                .bind(sub.interval_amount)
                .bind(payment.subscription_id)
                .execute(tx.as_mut())
                .await?;
        }

        tx.commit().await?;
        Ok(crate::Settlement::Applied)
    }

    pub fn pool(&self) -> &MySqlPool {
        &self.db
    }

    #[cfg(feature = "admin")]
    async fn fetch_recent<T>(
        &self,
        select: &str,
        from_where: &str,
        order_by: &str,
        binds: &[DateTime<Utc>],
        limit: u64,
    ) -> DbResult<(Vec<T>, u64)>
    where
        T: for<'r> sqlx::FromRow<'r, sqlx::mysql::MySqlRow> + Send + Unpin,
    {
        let count_sql = format!("SELECT COUNT(*) {from_where}");
        let mut count = sqlx::query_scalar::<_, i64>(&count_sql);
        for b in binds {
            count = count.bind(*b);
        }
        let total = count.fetch_one(&self.db).await?;

        let data_sql = format!("SELECT {select} {from_where} ORDER BY {order_by} LIMIT ?");
        let mut data = sqlx::query_as::<_, T>(&data_sql);
        for b in binds {
            data = data.bind(*b);
        }
        let rows = data.bind(limit).fetch_all(&self.db).await?;
        Ok((rows, total as u64))
    }
}

/// A paired `COUNT(*)` / `SELECT *` query over the same table, so a filtered
/// listing builds its row page and its total from one set of conditions.
///
/// [`Self::next`] emits `WHERE` for the first condition and `AND` for every
/// one after it, then hands back both builders so the caller pushes the same
/// fragment (and its binds) into each.
struct FilteredQuery<'a> {
    count: QueryBuilder<'a, sqlx::MySql>,
    data: QueryBuilder<'a, sqlx::MySql>,
    has_conditions: bool,
}

impl<'a> FilteredQuery<'a> {
    fn new(table: &str) -> Self {
        let mut count = QueryBuilder::new("SELECT COUNT(*) FROM ");
        count.push(table);
        let mut data = QueryBuilder::new("SELECT * FROM ");
        data.push(table);
        Self {
            count,
            data,
            has_conditions: false,
        }
    }

    /// Build over explicit `SELECT ... FROM ...` prefixes instead of a bare
    /// table, for a listing whose rows carry aggregates and therefore need a
    /// join. The count query is given separately because counting matching rows
    /// does not need the aggregate subquery the page does.
    ///
    /// Both prefixes must alias the filtered table the same way, since the
    /// conditions are appended to both verbatim.
    fn over(data_select: &str, count_select: &str) -> Self {
        Self {
            count: QueryBuilder::new(count_select.to_string()),
            data: QueryBuilder::new(data_select.to_string()),
            has_conditions: false,
        }
    }

    fn next(
        &mut self,
    ) -> (
        &mut QueryBuilder<'a, sqlx::MySql>,
        &mut QueryBuilder<'a, sqlx::MySql>,
    ) {
        let keyword = if self.has_conditions {
            " AND "
        } else {
            " WHERE "
        };
        self.has_conditions = true;
        self.count.push(keyword);
        self.data.push(keyword);
        (&mut self.count, &mut self.data)
    }

    /// Add an `x = ?` equality condition to both queries.
    fn eq<T>(&mut self, column: &str, value: T)
    where
        T: 'a + Clone + Send + sqlx::Type<sqlx::MySql> + sqlx::Encode<'a, sqlx::MySql>,
    {
        let (count, data) = self.next();
        count.push(column).push(" = ").push_bind(value.clone());
        data.push(column).push(" = ").push_bind(value);
    }

    /// Add a case-insensitive `LIKE %term%` condition across `columns`, OR'd
    /// together. LIKE wildcards in `term` are escaped so it matches literally.
    /// `NULL` columns are treated as empty strings rather than dropping the row.
    fn search(&mut self, columns: &[&str], term: &str) {
        let escaped = term
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let pattern = format!("%{}%", escaped.to_lowercase());

        let (count, data) = self.next();
        for query in [count, data] {
            query.push("(");
            for (i, column) in columns.iter().enumerate() {
                if i > 0 {
                    query.push(" OR ");
                }
                query
                    .push("LOWER(COALESCE(")
                    .push(column)
                    .push(", '')) LIKE ")
                    .push_bind(pattern.clone());
            }
            query.push(")");
        }
    }

    /// Run the count, then the ordered page, and return `(rows, total)`.
    async fn fetch<T>(
        mut self,
        pool: &sqlx::MySqlPool,
        order_by: &str,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<T>, u64)>
    where
        T: for<'r> sqlx::FromRow<'r, sqlx::mysql::MySqlRow> + Send + Unpin,
    {
        let total: i64 = self.count.build_query_scalar().fetch_one(pool).await?;

        self.data
            .push(" ORDER BY ")
            .push(order_by)
            .push(" LIMIT ")
            .push_bind(limit)
            .push(" OFFSET ")
            .push_bind(offset);
        let rows: Vec<T> = self.data.build_query_as().fetch_all(pool).await?;

        Ok((rows, total as u64))
    }
}

pub const MIGRATION_LOCK_NAME: &str = "lnvps_migrate";

async fn migrate_locked(pool: &MySqlPool, migrator: &sqlx::migrate::Migrator) -> DbResult<()> {
    let mut conn = pool.acquire().await?;
    conn.close_on_drop();
    let locked: Option<i64> = sqlx::query_scalar("select get_lock(?, 600)")
        .bind(MIGRATION_LOCK_NAME)
        .fetch_one(&mut *conn)
        .await?;
    if locked != Some(1) {
        return Err(anyhow!("timed out waiting for the migration lock").into());
    }
    let result = migrator.run_direct(&mut *conn).await;
    let _ = sqlx::query("select release_lock(?)")
        .bind(MIGRATION_LOCK_NAME)
        .execute(&mut *conn)
        .await;
    result?;
    Ok(())
}

impl LNVpsDbMysql {
    pub async fn migrate_with(&self, migrator: &sqlx::migrate::Migrator) -> DbResult<()> {
        migrate_locked(&self.db, migrator).await
    }
}

#[async_trait]
impl LNVpsDbBase for LNVpsDbMysql {
    async fn migrate(&self) -> DbResult<()> {
        migrate_locked(&self.db, &sqlx::migrate!()).await
    }

    async fn upsert_user(&self, pubkey: &[u8; 32]) -> DbResult<u64> {
        let res =
            sqlx::query("insert ignore into users(pubkey,contact_nip17) values(?,1) returning id")
                .bind(pubkey.as_slice())
                .fetch_optional(&self.db)
                .await?;
        Ok(match res {
            None => sqlx::query("select id from users where pubkey = ?")
                .bind(pubkey.as_slice())
                .fetch_one(&self.db)
                .await?
                .try_get(0)?,
            Some(res) => res.try_get(0)?,
        })
    }

    async fn upsert_oauth_user(&self, pubkey: &[u8; 32]) -> DbResult<u64> {
        // account_type=1 (OAuth), contact_nip17=0 — the synthetic pubkey is not
        // a real Nostr key so NIP-17 DMs must not be attempted.
        let res = sqlx::query(
            "insert ignore into users(pubkey,contact_nip17,account_type) values(?,0,1) returning id",
        )
        .bind(pubkey.as_slice())
        .fetch_optional(&self.db)
        .await?;
        Ok(match res {
            None => sqlx::query("select id from users where pubkey = ?")
                .bind(pubkey.as_slice())
                .fetch_one(&self.db)
                .await?
                .try_get(0)?,
            Some(res) => res.try_get(0)?,
        })
    }

    async fn upsert_webauthn_user(&self, pubkey: &[u8; 32]) -> DbResult<u64> {
        // account_type=2 (Webauthn), contact_nip17=0 — the synthetic pubkey is
        // not a real Nostr key so NIP-17 DMs must not be attempted.
        let res = sqlx::query(
            "insert ignore into users(pubkey,contact_nip17,account_type) values(?,0,2) returning id",
        )
        .bind(pubkey.as_slice())
        .fetch_optional(&self.db)
        .await?;
        Ok(match res {
            None => sqlx::query("select id from users where pubkey = ?")
                .bind(pubkey.as_slice())
                .fetch_one(&self.db)
                .await?
                .try_get(0)?,
            Some(res) => res.try_get(0)?,
        })
    }

    async fn insert_webauthn_credential(&self, cred: &WebauthnCredential) -> DbResult<u64> {
        Ok(sqlx::query(
            "insert into user_webauthn_credentials(user_id,cred_id,passkey,name) values(?,?,?,?) returning id",
        )
        .bind(cred.user_id)
        .bind(&cred.cred_id)
        .bind(&cred.passkey)
        .bind(&cred.name)
        .fetch_one(&self.db)
        .await?
        .try_get(0)?)
    }

    async fn list_webauthn_credentials(&self, user_id: u64) -> DbResult<Vec<WebauthnCredential>> {
        Ok(
            sqlx::query_as("select * from user_webauthn_credentials where user_id=?")
                .bind(user_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn get_webauthn_credential(&self, cred_id: &[u8]) -> DbResult<WebauthnCredential> {
        Ok(
            sqlx::query_as("select * from user_webauthn_credentials where cred_id=?")
                .bind(cred_id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn insert_api_token(&self, token: &crate::ApiToken) -> DbResult<u64> {
        Ok(sqlx::query(
            "insert into api_token(user_id,name,token_hash,scope,expires) values(?,?,?,?,?) returning id",
        )
        .bind(token.user_id)
        .bind(&token.name)
        .bind(&token.token_hash)
        .bind(&token.scope)
        .bind(token.expires)
        .fetch_one(&self.db)
        .await?
        .try_get(0)?)
    }

    async fn get_api_token_by_hash(&self, token_hash: &str) -> DbResult<crate::ApiToken> {
        Ok(sqlx::query_as("select * from api_token where token_hash=?")
            .bind(token_hash)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_api_tokens(&self, user_id: u64) -> DbResult<Vec<crate::ApiToken>> {
        Ok(
            sqlx::query_as("select * from api_token where user_id=? order by id")
                .bind(user_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn delete_api_token(&self, id: u64, user_id: u64) -> DbResult<()> {
        sqlx::query("delete from api_token where id=? and user_id=?")
            .bind(id)
            .bind(user_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn touch_api_token(&self, id: u64, ip: Option<&str>) -> DbResult<()> {
        sqlx::query("update api_token set last_used=current_timestamp, last_ip=? where id=?")
            .bind(ip)
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn update_webauthn_credential(&self, id: u64, passkey: &str) -> DbResult<()> {
        sqlx::query(
            "update user_webauthn_credentials set passkey=?, last_used=current_timestamp where id=?",
        )
        .bind(passkey)
        .bind(id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn delete_webauthn_credential(&self, id: u64, user_id: u64) -> DbResult<()> {
        sqlx::query("delete from user_webauthn_credentials where id=? and user_id=?")
            .bind(id)
            .bind(user_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn get_user(&self, id: u64) -> DbResult<User> {
        Ok(sqlx::query_as("select * from users where id=?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn update_user(&self, user: &User) -> DbResult<()> {
        let hash = if user.email.is_empty() {
            None
        } else {
            Some(crate::email_hash(user.email.as_str()).to_vec())
        };
        sqlx::query(
            "update users set email=?, email_hash=?, email_verified=?, email_verify_token=?, email_verify_sent=?, session_version=?, contact_nip17=?, contact_email=?, contact_telegram=?, telegram_chat_id=?, telegram_link_token=?, contact_whatsapp=?, whatsapp_number=?, whatsapp_verified=?, whatsapp_verify_code=?, whatsapp_verify_attempts=?, country_code=?, billing_name=?, billing_address_1=?, billing_address_2=?, billing_city=?, billing_state=?, billing_postcode=?, billing_tax_id=?, geo_country_code=?, geo_ip=?, geo_updated=? where id = ?",
        )
            .bind(&user.email)
            .bind(hash)
            .bind(user.email_verified)
            .bind(&user.email_verify_token)
            .bind(user.email_verify_sent)
            .bind(user.session_version)
            .bind(user.contact_nip17)
            .bind(user.contact_email)
            .bind(user.contact_telegram)
            .bind(user.telegram_chat_id)
            .bind(&user.telegram_link_token)
            .bind(user.contact_whatsapp)
            .bind(&user.whatsapp_number)
            .bind(user.whatsapp_verified)
            .bind(&user.whatsapp_verify_code)
            .bind(user.whatsapp_verify_attempts)
            .bind(&user.country_code)
            .bind(&user.billing_name)
            .bind(&user.billing_address_1)
            .bind(&user.billing_address_2)
            .bind(&user.billing_city)
            .bind(&user.billing_state)
            .bind(&user.billing_postcode)
            .bind(&user.billing_tax_id)
            .bind(&user.geo_country_code)
            .bind(&user.geo_ip)
            .bind(user.geo_updated)
            .bind(user.id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn set_user_geo(
        &self,
        user_id: u64,
        country_code: Option<&str>,
        ip: &str,
    ) -> DbResult<()> {
        sqlx::query(
            "update users set geo_country_code=?, geo_ip=?, geo_updated=current_timestamp where id=?",
        )
        .bind(country_code)
        .bind(ip)
        .bind(user_id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    /// Permanently purge a user and all of their associated data.
    ///
    /// Refuses to proceed while the user still has any non-deleted (live) VM —
    /// those must be deleted first so the hypervisor resources are torn down.
    /// Soft-deleted VM rows and every other user-owned record are removed inside
    /// a single transaction in foreign-key-safe order.
    async fn delete_user(&self, id: u64) -> DbResult<()> {
        // Guard: never purge a user who still has live VMs.
        let active_vms: i64 =
            sqlx::query_scalar("select count(*) from vm where user_id = ? and deleted = 0")
                .bind(id)
                .fetch_one(&self.db)
                .await?;
        if active_vms > 0 {
            return Err(DbError::Source(
                anyhow!("Cannot delete user with {active_vms} active VM(s); delete the VMs first")
                    .into_boxed_dyn_error(),
            ));
        }

        let mut tx = self.db.begin().await?;

        // Delete VM child records for every VM owned by the user (incl. soft-deleted).
        for child in [
            "delete from vm_ip_assignment where vm_id in (select id from vm where user_id = ?)",
            "delete from vm_firewall_rule where vm_id in (select id from vm where user_id = ?)",
            "delete from vm_history where vm_id in (select id from vm where user_id = ?)",
            // Traffic rows are absent by design: they cascade on the VM delete.
        ] {
            sqlx::query(child).bind(id).execute(&mut *tx).await?;
        }

        // Detach audit history the user initiated on other users' VMs.
        sqlx::query("update vm_history set initiated_by_user = null where initiated_by_user = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;

        // Capture the per-VM custom templates before removing the VMs. A
        // vm_custom_template row exists 1:1 with the VM that owns it, so once the
        // VM is gone the template must go too (its region-level vm_custom_pricing
        // is shared config and is left untouched).
        let custom_template_ids: Vec<u64> = sqlx::query_scalar(
            "select custom_template_id from vm where user_id = ? and custom_template_id is not null",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;

        // Remove the VMs themselves, then their per-VM custom templates.
        sqlx::query("delete from vm where user_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for template_id in custom_template_ids {
            sqlx::query("delete from vm_custom_template where id = ?")
                .bind(template_id)
                .execute(&mut *tx)
                .await?;
        }

        // Billing: payments before subscriptions (line items + IP-space rows
        // cascade from subscription/line item deletion). subscription_payment has
        // no cascade from users, so it must be cleared explicitly.
        sqlx::query("delete from subscription_payment where user_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("delete from subscription where user_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;

        // Nostr domains (handles cascade). nostr_domain.owner_id has no ON DELETE
        // CASCADE, so it must be cleared explicitly.
        sqlx::query("delete from nostr_domain where owner_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;

        // Finally the user row itself. The following children cascade on delete
        // (see 20260720130000_cascade_delete_child_tables.sql) and no longer need
        // explicit cleanup: user_ssh_key, user_webauthn_credentials,
        // user_payment_method, referral -> referral_payout. Admin role
        // assignments cascade on user_id and null out where this user was the
        // assigner.
        sqlx::query("delete from users where id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(())
    }

    async fn get_user_by_email_verify_token(&self, token: &str) -> DbResult<User> {
        Ok(sqlx::query_as(
            "select * from users where email_verify_token = ? and email_verify_token != ''",
        )
        .bind(token)
        .fetch_one(&self.db)
        .await?)
    }

    async fn get_user_by_telegram_link_token(&self, token: &str) -> DbResult<User> {
        Ok(sqlx::query_as(
            "select * from users where telegram_link_token = ? and telegram_link_token is not null",
        )
        .bind(token)
        .fetch_one(&self.db)
        .await?)
    }

    async fn link_telegram_chat(&self, user_id: u64, chat_id: i64) -> DbResult<()> {
        sqlx::query(
            "update users set telegram_chat_id = ?, contact_telegram = 1, telegram_link_token = null where id = ?",
        )
        .bind(chat_id)
        .bind(user_id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn insert_swap_order_client(&self, record: &SwapOrderClient) -> DbResult<u64> {
        let res = sqlx::query(
            "insert into swap_order_client (user_id, order_id, payment_id, coin, ip, user_agent, accept_language) values (?, ?, ?, ?, ?, ?, ?) returning id",
        )
        .bind(record.user_id)
        .bind(&record.order_id)
        .bind(&record.payment_id)
        .bind(&record.coin)
        .bind(&record.ip)
        .bind(&record.user_agent)
        .bind(&record.accept_language)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn purge_swap_order_clients(&self, days: u32) -> DbResult<u64> {
        let res =
            sqlx::query("delete from swap_order_client where created < NOW() - INTERVAL ? DAY")
                .bind(days)
                .execute(&self.db)
                .await?;
        Ok(res.rows_affected())
    }

    async fn purge_user_geo_ips(&self, days: u32) -> DbResult<u64> {
        let res = sqlx::query(
            "update users set geo_ip = null where geo_ip is not null and geo_updated < NOW() - INTERVAL ? DAY",
        )
        .bind(days)
        .execute(&self.db)
        .await?;
        Ok(res.rows_affected())
    }

    async fn insert_abuse_case(&self, case: &AbuseCase) -> DbResult<u64> {
        let res = sqlx::query(
            "insert into abuse_case (vm_id, user_id, kind, reported_ip, incident_at, reporter_email, summary, proceedings_started) values (?, ?, ?, ?, ?, ?, ?, ?) returning id",
        )
        .bind(case.vm_id)
        .bind(case.user_id)
        .bind(case.kind)
        .bind(&case.reported_ip)
        .bind(case.incident_at)
        .bind(&case.reporter_email)
        .bind(&case.summary)
        .bind(case.proceedings_started)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn get_abuse_case(&self, id: u64) -> DbResult<AbuseCase> {
        Ok(sqlx::query_as("select * from abuse_case where id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_abuse_cases(
        &self,
        limit: u64,
        offset: u64,
        user_id: Option<u64>,
        vm_id: Option<u64>,
        open: Option<bool>,
    ) -> DbResult<(Vec<AbuseCase>, u64)> {
        let filter = "from abuse_case where (? is null or user_id = ?) and (? is null or vm_id = ?) and (? is null or (closed_at is null) = ?)";
        let rows = sqlx::query_as(&format!(
            "select * {filter} order by created desc, id desc limit ? offset ?"
        ))
        .bind(user_id)
        .bind(user_id)
        .bind(vm_id)
        .bind(vm_id)
        .bind(open)
        .bind(open)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        let total: i64 = sqlx::query_scalar(&format!("select count(*) {filter}"))
            .bind(user_id)
            .bind(user_id)
            .bind(vm_id)
            .bind(vm_id)
            .bind(open)
            .bind(open)
            .fetch_one(&self.db)
            .await?;
        Ok((rows, total as u64))
    }

    async fn close_abuse_case(&self, id: u64) -> DbResult<()> {
        sqlx::query("update abuse_case set closed_at = NOW() where id = ? and closed_at is null")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn insert_abuse_action(&self, action: &AbuseAction) -> DbResult<u64> {
        let res = sqlx::query(
            "insert into abuse_action (case_id, kind, reason, facts, legal_basis, followed_report, notice_withheld, admin_user_id) values (?, ?, ?, ?, ?, ?, ?, ?) returning id",
        )
        .bind(action.case_id)
        .bind(action.kind)
        .bind(&action.reason)
        .bind(&action.facts)
        .bind(&action.legal_basis)
        .bind(action.followed_report)
        .bind(&action.notice_withheld)
        .bind(action.admin_user_id)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn get_abuse_action(&self, id: u64) -> DbResult<AbuseAction> {
        Ok(sqlx::query_as("select * from abuse_action where id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_abuse_actions(&self, case_id: u64) -> DbResult<Vec<AbuseAction>> {
        Ok(
            sqlx::query_as("select * from abuse_action where case_id = ? order by id")
                .bind(case_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn set_abuse_action_notified(&self, id: u64) -> DbResult<()> {
        sqlx::query("update abuse_action set notified_at = NOW() where id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn insert_abuse_challenge(&self, challenge: &AbuseChallenge) -> DbResult<u64> {
        let res = sqlx::query(
            "insert into abuse_challenge (case_id, action_id, message) values (?, ?, ?) returning id",
        )
        .bind(challenge.case_id)
        .bind(challenge.action_id)
        .bind(&challenge.message)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn get_abuse_challenge(&self, id: u64) -> DbResult<AbuseChallenge> {
        Ok(sqlx::query_as("select * from abuse_challenge where id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_abuse_challenges(&self, case_id: u64) -> DbResult<Vec<AbuseChallenge>> {
        Ok(
            sqlx::query_as("select * from abuse_challenge where case_id = ? order by id")
                .bind(case_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn decide_abuse_challenge(
        &self,
        id: u64,
        outcome: AbuseChallengeOutcome,
        response: &str,
        decided_by: u64,
    ) -> DbResult<()> {
        sqlx::query(
            "update abuse_challenge set outcome = ?, response = ?, decided_by = ?, decided_at = NOW() where id = ?",
        )
        .bind(outcome)
        .bind(response)
        .bind(decided_by)
        .bind(id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn purge_abuse_cases(&self) -> DbResult<u64> {
        let res = sqlx::query(
            "delete from abuse_case where closed_at is not null and (case when kind = 2 then created else closed_at end) < NOW() - INTERVAL (case when kind = 2 and proceedings_started = 0 then 183 else 365 end) DAY",
        )
        .execute(&self.db)
        .await?;
        Ok(res.rows_affected())
    }

    async fn insert_sanctions_list(&self, list: &crate::SanctionsList) -> DbResult<u64> {
        let res = sqlx::query(
            "insert into sanctions_list (source, version, sha256, entry_count, entries, fetched, checked) values (?, ?, ?, ?, ?, ?, ?) returning id",
        )
        .bind(&list.source)
        .bind(&list.version)
        .bind(&list.sha256)
        .bind(list.entry_count)
        .bind(&list.entries)
        .bind(list.fetched)
        .bind(list.checked)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn get_sanctions_list(&self, id: u64) -> DbResult<crate::SanctionsList> {
        Ok(sqlx::query_as("select * from sanctions_list where id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_sanctions_lists(&self) -> DbResult<Vec<crate::SanctionsListInfo>> {
        Ok(sqlx::query_as(
            "select l.id, l.source, l.version, l.sha256, l.entry_count, l.fetched, l.checked from sanctions_list l where l.id = (select max(i.id) from sanctions_list i where i.source = l.source) order by l.source",
        )
        .fetch_all(&self.db)
        .await?)
    }

    async fn touch_sanctions_list(&self, id: u64) -> DbResult<()> {
        sqlx::query("update sanctions_list set checked = NOW() where id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn prune_sanctions_lists(&self, source: &str, keep: u64) -> DbResult<u64> {
        let ids: Vec<u64> = sqlx::query_scalar(
            "select id from sanctions_list where source = ? order by id desc limit 18446744073709551615 offset ?",
        )
        .bind(source)
        .bind(keep)
        .fetch_all(&self.db)
        .await?;
        let mut removed = 0;
        for id in ids {
            removed += sqlx::query("delete from sanctions_list where id = ?")
                .bind(id)
                .execute(&self.db)
                .await?
                .rows_affected();
        }
        Ok(removed)
    }

    async fn insert_sanctions_match(&self, m: &crate::SanctionsMatch) -> DbResult<Option<u64>> {
        let res = sqlx::query(
            "insert ignore into sanctions_match (subject, user_id, payment_ref, field, subject_value, subject_hash, list_id, list_source, list_version, list_fetched, entry_id, entry_name, score, status) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(m.subject)
        .bind(m.user_id)
        .bind(&m.payment_ref)
        .bind(m.field)
        .bind(&m.subject_value)
        .bind(&m.subject_hash)
        .bind(m.list_id)
        .bind(&m.list_source)
        .bind(&m.list_version)
        .bind(m.list_fetched)
        .bind(&m.entry_id)
        .bind(&m.entry_name)
        .bind(m.score)
        .bind(m.status)
        .execute(&self.db)
        .await?;
        Ok((res.rows_affected() > 0).then(|| res.last_insert_id()))
    }

    async fn get_sanctions_match(&self, id: u64) -> DbResult<crate::SanctionsMatch> {
        Ok(sqlx::query_as("select * from sanctions_match where id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_sanctions_matches(
        &self,
        filter: &crate::SanctionsMatchFilter,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<crate::SanctionsMatch>, u64)> {
        let clause = "from sanctions_match where (? is null or subject = ?) and (? is null or status = ?) and (? is null or (status in (0, 1)) = ?) and (? is null or user_id = ?) and (? is null or payment_ref = ?)";
        let status = filter.status;
        let rows = sqlx::query_as(&format!(
            "select * {clause} order by id desc limit ? offset ?"
        ))
        .bind(filter.subject)
        .bind(filter.subject)
        .bind(status)
        .bind(status)
        .bind(filter.open)
        .bind(filter.open)
        .bind(filter.user_id)
        .bind(filter.user_id)
        .bind(&filter.payment_ref)
        .bind(&filter.payment_ref)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        let total: i64 = sqlx::query_scalar(&format!("select count(*) {clause}"))
            .bind(filter.subject)
            .bind(filter.subject)
            .bind(status)
            .bind(status)
            .bind(filter.open)
            .bind(filter.open)
            .bind(filter.user_id)
            .bind(filter.user_id)
            .bind(&filter.payment_ref)
            .bind(&filter.payment_ref)
            .fetch_one(&self.db)
            .await?;
        Ok((rows, total as u64))
    }

    async fn resolve_sanctions_match(
        &self,
        id: u64,
        status: crate::SanctionsMatchStatus,
        admin_id: u64,
        reason: &str,
    ) -> DbResult<bool> {
        let res = sqlx::query(
            "update sanctions_match set status = ?, resolved_by = ?, resolved_at = NOW(), resolution_reason = ? where id = ? and status in (0, 1)",
        )
        .bind(status)
        .bind(admin_id)
        .bind(reason)
        .bind(id)
        .execute(&self.db)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn insert_payment_screening(&self, s: &crate::PaymentScreening) -> DbResult<bool> {
        let res = sqlx::query(
            "insert ignore into payment_screening (payment_ref, payment_id, user_id, payment_method, mode, provider, result, held, sources, address, amount_msat) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&s.payment_ref)
        .bind(&s.payment_id)
        .bind(s.user_id)
        .bind(s.payment_method)
        .bind(s.mode)
        .bind(&s.provider)
        .bind(&s.result)
        .bind(s.held)
        .bind(&s.sources)
        .bind(&s.address)
        .bind(s.amount_msat)
        .execute(&self.db)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn get_payment_screening(
        &self,
        payment_ref: &str,
    ) -> DbResult<Option<crate::PaymentScreening>> {
        Ok(
            sqlx::query_as("select * from payment_screening where payment_ref = ?")
                .bind(payment_ref)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn update_payment_screening(&self, s: &crate::PaymentScreening) -> DbResult<()> {
        sqlx::query(
            "update payment_screening set payment_id = ?, user_id = ?, payment_method = ?, mode = ?, provider = ?, result = ?, held = ?, sources = ?, address = ?, amount_msat = ? where payment_ref = ?",
        )
        .bind(&s.payment_id)
        .bind(s.user_id)
        .bind(s.payment_method)
        .bind(s.mode)
        .bind(&s.provider)
        .bind(&s.result)
        .bind(s.held)
        .bind(&s.sources)
        .bind(&s.address)
        .bind(s.amount_msat)
        .bind(&s.payment_ref)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn list_payment_screenings(
        &self,
        filter: &crate::PaymentScreeningFilter,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<crate::PaymentScreening>, u64)> {
        let clause = "from payment_screening where (? is null or payment_id = ?) and (? is null or user_id = ?) and (? is null or (held = 1 and released_at is null) = ?)";
        let rows = sqlx::query_as(&format!(
            "select * {clause} order by id desc limit ? offset ?"
        ))
        .bind(&filter.payment_id)
        .bind(&filter.payment_id)
        .bind(filter.user_id)
        .bind(filter.user_id)
        .bind(filter.held)
        .bind(filter.held)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        let total: i64 = sqlx::query_scalar(&format!("select count(*) {clause}"))
            .bind(&filter.payment_id)
            .bind(&filter.payment_id)
            .bind(filter.user_id)
            .bind(filter.user_id)
            .bind(filter.held)
            .bind(filter.held)
            .fetch_one(&self.db)
            .await?;
        Ok((rows, total as u64))
    }

    async fn release_payment_screening(&self, payment_ref: &str) -> DbResult<bool> {
        let res = sqlx::query(
            "update payment_screening set released_at = NOW() where payment_ref = ? and held = 1 and released_at is null",
        )
        .bind(payment_ref)
        .execute(&self.db)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_users(&self) -> DbResult<Vec<User>> {
        Ok(sqlx::query_as("select * from users")
            .fetch_all(&self.db)
            .await?)
    }

    async fn list_users_by_ids(&self, ids: &[u64]) -> DbResult<Vec<User>> {
        if ids.is_empty() {
            return Ok(vec![]);
        }
        let mut query = sqlx::QueryBuilder::new("SELECT * FROM users WHERE id IN (");
        let mut separated = query.separated(", ");
        for id in ids {
            separated.push_bind(id);
        }
        query.push(")");
        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn list_users_paginated(&self, limit: u64, offset: u64) -> DbResult<Vec<User>> {
        Ok(
            sqlx::query_as("select * from users order by id limit ? offset ?")
                .bind(limit)
                .bind(offset)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn count_users(&self) -> DbResult<u64> {
        Ok(sqlx::query("select count(*) as count from users")
            .fetch_one(&self.db)
            .await?
            .try_get(0)?)
    }

    async fn insert_user_payment_method(&self, pm: &UserPaymentMethod) -> DbResult<u64> {
        Ok(sqlx::query(
            "insert into user_payment_method(user_id,provider,name,external_customer_id,external_id,gateway_method_id,card_brand,card_last_four,exp_month,exp_year,is_default,enabled) values(?,?,?,?,?,?,?,?,?,?,?,?) returning id",
        )
        .bind(pm.user_id)
        .bind(&pm.provider)
        .bind(&pm.name)
        .bind(&pm.external_customer_id)
        .bind(&pm.external_id)
        .bind(pm.gateway_method_id)
        .bind(&pm.card_brand)
        .bind(&pm.card_last_four)
        .bind(pm.exp_month)
        .bind(pm.exp_year)
        .bind(pm.is_default)
        .bind(pm.enabled)
        .fetch_one(&self.db)
        .await?
        .try_get(0)?)
    }

    async fn list_user_payment_methods(
        &self,
        user_id: u64,
        provider: Option<&str>,
    ) -> DbResult<Vec<UserPaymentMethod>> {
        Ok(if let Some(provider) = provider {
            sqlx::query_as(
                "select * from user_payment_method where user_id=? and provider=? order by is_default desc, id asc",
            )
            .bind(user_id)
            .bind(provider)
            .fetch_all(&self.db)
            .await?
        } else {
            sqlx::query_as(
                "select * from user_payment_method where user_id=? order by is_default desc, id asc",
            )
            .bind(user_id)
            .fetch_all(&self.db)
            .await?
        })
    }

    async fn get_user_payment_method(&self, id: u64) -> DbResult<UserPaymentMethod> {
        Ok(
            sqlx::query_as("select * from user_payment_method where id=?")
                .bind(id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn admin_list_user_payment_methods_paginated(
        &self,
        limit: u64,
        offset: u64,
        user_id: Option<u64>,
    ) -> DbResult<(Vec<UserPaymentMethod>, u64)> {
        if let Some(user_id) = user_id {
            let total: i64 =
                sqlx::query_scalar("select count(*) from user_payment_method where user_id=?")
                    .bind(user_id)
                    .fetch_one(&self.db)
                    .await?;
            let rows = sqlx::query_as(
                "select * from user_payment_method where user_id=? order by id desc limit ? offset ?",
            )
            .bind(user_id)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db)
            .await?;
            Ok((rows, total as u64))
        } else {
            let total: i64 = sqlx::query_scalar("select count(*) from user_payment_method")
                .fetch_one(&self.db)
                .await?;
            let rows = sqlx::query_as(
                "select * from user_payment_method order by id desc limit ? offset ?",
            )
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db)
            .await?;
            Ok((rows, total as u64))
        }
    }

    async fn update_user_payment_method(&self, pm: &UserPaymentMethod) -> DbResult<()> {
        sqlx::query(
            "update user_payment_method set name=?,gateway_method_id=?,card_brand=?,card_last_four=?,exp_month=?,exp_year=?,is_default=?,enabled=? where id=?",
        )
        .bind(&pm.name)
        .bind(pm.gateway_method_id)
        .bind(&pm.card_brand)
        .bind(&pm.card_last_four)
        .bind(pm.exp_month)
        .bind(pm.exp_year)
        .bind(pm.is_default)
        .bind(pm.enabled)
        .bind(pm.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn delete_user_payment_method(&self, id: u64) -> DbResult<()> {
        sqlx::query("delete from user_payment_method where id=?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn insert_user_ssh_key(&self, new_key: &UserSshKey) -> DbResult<u64> {
        Ok(sqlx::query(
            "insert into user_ssh_key(name,user_id,key_data) values(?, ?, ?) returning id",
        )
        .bind(&new_key.name)
        .bind(new_key.user_id)
        .bind(&new_key.key_data)
        .fetch_one(&self.db)
        .await?
        .try_get(0)?)
    }

    async fn get_user_ssh_key(&self, id: u64) -> DbResult<UserSshKey> {
        Ok(sqlx::query_as("select * from user_ssh_key where id=?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_user_ssh_keys_by_ids(&self, ids: &[u64]) -> DbResult<Vec<UserSshKey>> {
        if ids.is_empty() {
            return Ok(vec![]);
        }
        let mut query = sqlx::QueryBuilder::new("select * from user_ssh_key where id in (");
        let mut separated = query.separated(", ");
        for id in ids {
            separated.push_bind(id);
        }
        query.push(")");
        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn delete_user_ssh_key(&self, id: u64) -> DbResult<()> {
        sqlx::query("delete from user_ssh_key where id=?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn list_user_ssh_key(&self, user_id: u64) -> DbResult<Vec<UserSshKey>> {
        Ok(
            sqlx::query_as("select * from user_ssh_key where user_id = ?")
                .bind(user_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_host_region(&self) -> DbResult<Vec<Region>> {
        Ok(sqlx::query_as("select * from region where enabled=1")
            .fetch_all(&self.db)
            .await?)
    }

    async fn list_host_region_all(&self) -> DbResult<Vec<Region>> {
        Ok(sqlx::query_as("select * from region")
            .fetch_all(&self.db)
            .await?)
    }

    async fn get_host_region(&self, id: u64) -> DbResult<Region> {
        Ok(sqlx::query_as("select * from region where id=?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_host_region_by_name(&self, name: &str) -> DbResult<Region> {
        Ok(sqlx::query_as("select * from region where name like ?")
            .bind(name)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_hosts(&self) -> DbResult<Vec<VmHost>> {
        Ok(sqlx::query_as("select h.* from vm_host h,region hr where h.enabled = 1 and h.deleted = 0 and h.region_id = hr.id and hr.enabled = 1")
            .fetch_all(&self.db)
            .await?)
    }

    async fn list_hosts_all(&self) -> DbResult<Vec<VmHost>> {
        Ok(sqlx::query_as("select * from vm_host")
            .fetch_all(&self.db)
            .await?)
    }

    async fn list_hosts_paginated(&self, limit: u64, offset: u64) -> DbResult<(Vec<VmHost>, u64)> {
        // Get total count
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM vm_host h, region hr WHERE h.enabled = 1 AND h.deleted = 0 AND h.region_id = hr.id AND hr.enabled = 1"
        )
        .fetch_one(&self.db)
        .await?;

        // Get paginated results
        let hosts = sqlx::query_as(
            "SELECT h.* FROM vm_host h, region hr WHERE h.enabled = 1 AND h.deleted = 0 AND h.region_id = hr.id AND hr.enabled = 1 ORDER BY h.name LIMIT ? OFFSET ?"
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        Ok((hosts, total as u64))
    }

    async fn list_hosts_with_regions_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<(VmHost, Region)>, u64)> {
        // Get total count
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM vm_host h, region hr WHERE h.enabled = 1 AND h.deleted = 0 AND h.region_id = hr.id AND hr.enabled = 1"
        )
        .fetch_one(&self.db)
        .await?;

        // Get paginated results with region info
        let rows = sqlx::query(
            "SELECT h.*, hr.id as region_id, hr.name as region_name, hr.enabled as region_enabled, hr.company_id as region_company_id, hr.country_code as region_country_code 
             FROM vm_host h, region hr 
             WHERE h.enabled = 1 AND h.deleted = 0 AND h.region_id = hr.id AND hr.enabled = 1 
             ORDER BY h.name LIMIT ? OFFSET ?"
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        let mut results = Vec::new();
        for row in rows {
            let host = VmHost {
                id: row.get("id"),
                kind: row.get("kind"),
                region_id: row.get("region_id"),
                name: row.get("name"),
                ip: row.get("ip"),
                cpu: row.get("cpu"),
                cpu_mfg: row.get("cpu_mfg"),
                cpu_arch: row.get("cpu_arch"),
                cpu_features: row.get("cpu_features"),
                memory: row.get("memory"),
                enabled: row.get("enabled"),
                api_token: row.get("api_token"),
                load_cpu: row.get("load_cpu"),
                load_memory: row.get("load_memory"),
                load_disk: row.get("load_disk"),
                vlan_id: row.get("vlan_id"),
                mtu: row.get("mtu"),
                ssh_user: row.get("ssh_user"),
                ssh_key: row.get("ssh_key"),
                sunset_date: row.get("sunset_date"),
                marketplace_node_id: row.get("marketplace_node_id"),
                deleted: row.get("deleted"),
            };

            let region = Region {
                id: row.get("region_id"),
                name: row.get("region_name"),
                enabled: row.get("region_enabled"),
                company_id: row.get("region_company_id"),
                country_code: row.get("region_country_code"),
            };

            results.push((host, region));
        }

        Ok((results, total as u64))
    }

    async fn get_host(&self, id: u64) -> DbResult<VmHost> {
        Ok(sqlx::query_as("select * from vm_host where id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn update_host(&self, host: &VmHost) -> DbResult<()> {
        sqlx::query(
            "UPDATE vm_host SET kind = ?, region_id = ?, name = ?, ip = ?, cpu = ?, \
             cpu_mfg = ?, cpu_arch = ?, cpu_features = ?, memory = ?, enabled = ?, \
             api_token = ?, load_cpu = ?, load_memory = ?, load_disk = ?, vlan_id = ?, \
             mtu = ?, ssh_user = ?, ssh_key = ?, sunset_date = ? WHERE id = ?",
        )
        .bind(&host.kind)
        .bind(host.region_id)
        .bind(&host.name)
        .bind(&host.ip)
        .bind(host.cpu)
        .bind(&host.cpu_mfg)
        .bind(&host.cpu_arch)
        .bind(&host.cpu_features)
        .bind(host.memory)
        .bind(host.enabled)
        .bind(&host.api_token)
        .bind(host.load_cpu)
        .bind(host.load_memory)
        .bind(host.load_disk)
        .bind(host.vlan_id)
        .bind(host.mtu)
        .bind(&host.ssh_user)
        .bind(&host.ssh_key)
        .bind(host.sunset_date)
        .bind(host.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn create_host(&self, host: &VmHost) -> DbResult<u64> {
        let result = sqlx::query(
            // `marketplace_node_id` is written here and nowhere else: a host is
            // bound to the node that backs it when approval creates it, and a
            // host cannot later change which machine it is. Leaving it out of
            // the INSERT would have made every approved node's host look
            // LNVPS-owned.
            "INSERT INTO vm_host (kind, region_id, name, ip, cpu, cpu_mfg, cpu_arch, \
             cpu_features, memory, enabled, api_token, load_cpu, load_memory, load_disk, \
             vlan_id, mtu, ssh_user, ssh_key, sunset_date, marketplace_node_id) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&host.kind)
        .bind(host.region_id)
        .bind(&host.name)
        .bind(&host.ip)
        .bind(host.cpu)
        .bind(&host.cpu_mfg)
        .bind(&host.cpu_arch)
        .bind(&host.cpu_features)
        .bind(host.memory)
        .bind(host.enabled)
        .bind(&host.api_token)
        .bind(host.load_cpu)
        .bind(host.load_memory)
        .bind(host.load_disk)
        .bind(host.vlan_id)
        .bind(host.mtu)
        .bind(&host.ssh_user)
        .bind(&host.ssh_key)
        .bind(host.sunset_date)
        .bind(host.marketplace_node_id)
        .execute(&self.db)
        .await?;
        Ok(result.last_insert_id())
    }

    async fn list_host_disks(&self, host_id: u64) -> DbResult<Vec<VmHostDisk>> {
        Ok(
            sqlx::query_as("select * from vm_host_disk where host_id = ? and enabled = 1")
                .bind(host_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_host_disks_all(&self, host_id: u64) -> DbResult<Vec<VmHostDisk>> {
        Ok(
            sqlx::query_as("select * from vm_host_disk where host_id = ?")
                .bind(host_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn get_host_disk(&self, disk_id: u64) -> DbResult<VmHostDisk> {
        Ok(sqlx::query_as("select * from vm_host_disk where id = ?")
            .bind(disk_id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn update_host_disk(&self, disk: &VmHostDisk) -> DbResult<()> {
        sqlx::query(
            "update vm_host_disk set name=?,size=?,kind=?,interface=?,enabled=? where id=?",
        )
        .bind(&disk.name)
        .bind(disk.size)
        .bind(disk.kind)
        .bind(disk.interface)
        .bind(disk.enabled)
        .bind(disk.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn create_host_disk(&self, disk: &VmHostDisk) -> DbResult<u64> {
        let result = sqlx::query("insert into vm_host_disk (host_id,name,size,kind,interface,enabled) values (?,?,?,?,?,?)")
            .bind(disk.host_id)
            .bind(&disk.name)
            .bind(disk.size)
            .bind(disk.kind)
            .bind(disk.interface)
            .bind(disk.enabled)
            .execute(&self.db)
            .await?;
        Ok(result.last_insert_id())
    }

    async fn get_os_image(&self, id: u64) -> DbResult<VmOsImage> {
        Ok(sqlx::query_as("select * from vm_os_image where id=?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_os_image(&self) -> DbResult<Vec<VmOsImage>> {
        Ok(sqlx::query_as("select * from vm_os_image")
            .fetch_all(&self.db)
            .await?)
    }

    async fn count_vms_by_os_image(&self) -> DbResult<Vec<(u64, u64)>> {
        Ok(sqlx::query_as(
            "SELECT image_id, CAST(COUNT(*) AS UNSIGNED) FROM vm WHERE deleted = 0 GROUP BY image_id",
        )
        .fetch_all(&self.db)
        .await?)
    }

    async fn update_os_image(&self, image: &VmOsImage) -> DbResult<()> {
        sqlx::query(
            "UPDATE vm_os_image SET distribution=?, flavour=?, version=?, enabled=?, release_date=?, url=?, cpu_arch=?, default_username=?, sha2=?, sha2_url=?, encrypted=? WHERE id=?"
        )
        .bind(image.distribution as u16)
        .bind(&image.flavour)
        .bind(&image.version)
        .bind(image.enabled)
        .bind(image.release_date)
        .bind(&image.url)
        .bind(image.cpu_arch as u16)
        .bind(&image.default_username)
        .bind(&image.sha2)
        .bind(&image.sha2_url)
        .bind(image.encrypted)
        .bind(image.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn get_ip_range(&self, id: u64) -> DbResult<IpRange> {
        Ok(sqlx::query_as("select * from ip_range where id=?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_ip_range(&self) -> DbResult<Vec<IpRange>> {
        Ok(sqlx::query_as("select * from ip_range where enabled = 1")
            .fetch_all(&self.db)
            .await?)
    }

    async fn list_ip_range_in_region(&self, region_id: u64) -> DbResult<Vec<IpRange>> {
        Ok(
            sqlx::query_as("select * from ip_range where region_id = ? and enabled = 1")
                .bind(region_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_ip_providers(&self) -> DbResult<Vec<IpProvider>> {
        Ok(sqlx::query_as("select * from ip_provider order by name")
            .fetch_all(&self.db)
            .await?)
    }

    async fn get_ip_provider(&self, id: u64) -> DbResult<IpProvider> {
        Ok(sqlx::query_as("select * from ip_provider where id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_ip_provider_by_name(&self, name: &str) -> DbResult<Option<IpProvider>> {
        Ok(sqlx::query_as("select * from ip_provider where name = ?")
            .bind(name)
            .fetch_optional(&self.db)
            .await?)
    }

    async fn insert_ip_provider(&self, p: &IpProvider) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO ip_provider (name, kind, enabled, url, token, subsidiary, rir, gateway, \
             access_policy_id, approval_required, monthly_spend_cap, currency, enable_ranges_on_delivery) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&p.name)
        .bind(p.kind)
        .bind(p.enabled)
        .bind(&p.url)
        .bind(&p.token)
        .bind(&p.subsidiary)
        .bind(&p.rir)
        .bind(&p.gateway)
        .bind(p.access_policy_id)
        .bind(p.approval_required)
        .bind(p.monthly_spend_cap)
        .bind(&p.currency)
        .bind(p.enable_ranges_on_delivery)
        .execute(&self.db)
        .await?;
        Ok(res.last_insert_id())
    }

    async fn update_ip_provider(&self, p: &IpProvider) -> DbResult<()> {
        sqlx::query(
            "UPDATE ip_provider SET name = ?, kind = ?, enabled = ?, url = ?, token = ?, subsidiary = ?, \
             rir = ?, gateway = ?, access_policy_id = ?, approval_required = ?, monthly_spend_cap = ?, \
             currency = ?, enable_ranges_on_delivery = ? WHERE id = ?",
        )
        .bind(&p.name)
        .bind(p.kind)
        .bind(p.enabled)
        .bind(&p.url)
        .bind(&p.token)
        .bind(&p.subsidiary)
        .bind(&p.rir)
        .bind(&p.gateway)
        .bind(p.access_policy_id)
        .bind(p.approval_required)
        .bind(p.monthly_spend_cap)
        .bind(&p.currency)
        .bind(p.enable_ranges_on_delivery)
        .bind(p.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn delete_ip_provider(&self, id: u64) -> DbResult<()> {
        let p = self.get_ip_provider(id).await?;
        let orders: i64 = sqlx::query_scalar("select count(*) from ip_order where provider = ?")
            .bind(&p.name)
            .fetch_one(&self.db)
            .await?;
        if orders > 0 {
            return Err(DbError::Source(
                anyhow!("Cannot delete IP provider: {} orders reference it", orders)
                    .into_boxed_dyn_error(),
            ));
        }
        sqlx::query("delete from ip_provider where id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn list_ip_provider_regions(
        &self,
        provider_id: Option<u64>,
        region_id: Option<u64>,
    ) -> DbResult<Vec<IpProviderRegion>> {
        Ok(sqlx::query_as(
            "select * from ip_provider_region where (? is null or provider_id = ?) \
             and (? is null or region_id = ?) order by id",
        )
        .bind(provider_id)
        .bind(provider_id)
        .bind(region_id)
        .bind(region_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn get_ip_provider_region(&self, id: u64) -> DbResult<IpProviderRegion> {
        Ok(
            sqlx::query_as("select * from ip_provider_region where id = ?")
                .bind(id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn insert_ip_provider_region(&self, r: &IpProviderRegion) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO ip_provider_region (provider_id, region_id, country, destination, prefix_len, \
             quantity, auto_threshold, enabled, when_no_ip, sell_without_capacity, wait_refund_hours) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(r.provider_id)
        .bind(r.region_id)
        .bind(&r.country)
        .bind(&r.destination)
        .bind(r.prefix_len)
        .bind(r.quantity)
        .bind(r.auto_threshold)
        .bind(r.enabled)
        .bind(r.when_no_ip)
        .bind(r.sell_without_capacity)
        .bind(r.wait_refund_hours)
        .execute(&self.db)
        .await?;
        Ok(res.last_insert_id())
    }

    async fn update_ip_provider_region(&self, r: &IpProviderRegion) -> DbResult<()> {
        sqlx::query(
            "UPDATE ip_provider_region SET country = ?, destination = ?, prefix_len = ?, quantity = ?, \
             auto_threshold = ?, enabled = ?, when_no_ip = ?, sell_without_capacity = ?, \
             wait_refund_hours = ? WHERE id = ?",
        )
        .bind(&r.country)
        .bind(&r.destination)
        .bind(r.prefix_len)
        .bind(r.quantity)
        .bind(r.auto_threshold)
        .bind(r.enabled)
        .bind(r.when_no_ip)
        .bind(r.sell_without_capacity)
        .bind(r.wait_refund_hours)
        .bind(r.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn delete_ip_provider_region(&self, id: u64) -> DbResult<()> {
        sqlx::query("delete from ip_provider_region where id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn get_vm_ip_wait(&self, vm_id: u64) -> DbResult<Option<VmIpWait>> {
        Ok(sqlx::query_as("select * from vm_ip_wait where vm_id = ?")
            .bind(vm_id)
            .fetch_optional(&self.db)
            .await?)
    }

    async fn insert_vm_ip_wait(&self, w: &VmIpWait) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO vm_ip_wait (vm_id, region_id, ip4_needed, ip_order_id, released) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(w.vm_id)
        .bind(w.region_id)
        .bind(w.ip4_needed)
        .bind(w.ip_order_id)
        .bind(w.released)
        .execute(&self.db)
        .await?;
        Ok(res.last_insert_id())
    }

    async fn list_vm_ip_waits(&self, region_id: Option<u64>) -> DbResult<Vec<VmIpWait>> {
        Ok(sqlx::query_as(
            "select * from vm_ip_wait where (? is null or region_id = ?) order by created, id",
        )
        .bind(region_id)
        .bind(region_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn set_vm_ip_wait_order(&self, vm_id: u64, ip_order_id: Option<u64>) -> DbResult<()> {
        sqlx::query("update vm_ip_wait set ip_order_id = ? where vm_id = ?")
            .bind(ip_order_id)
            .bind(vm_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn set_vm_ip_wait_released(&self, vm_id: u64, released: bool) -> DbResult<()> {
        sqlx::query("update vm_ip_wait set released = ? where vm_id = ?")
            .bind(released)
            .bind(vm_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn delete_vm_ip_wait(&self, vm_id: u64) -> DbResult<()> {
        sqlx::query("delete from vm_ip_wait where vm_id = ?")
            .bind(vm_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn insert_vm_migration(&self, m: &VmMigration) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO vm_migration (vm_id, source_host_id, source_disk_id, target_host_id, \
             target_disk_id, state, phase, options, old_ips, source_retained, needs_attention, \
             source_was_running, flipped, bytes_copied, bytes_sent, checksum, error, initiated_by) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(m.vm_id)
        .bind(m.source_host_id)
        .bind(m.source_disk_id)
        .bind(m.target_host_id)
        .bind(m.target_disk_id)
        .bind(m.state)
        .bind(&m.phase)
        .bind(&m.options)
        .bind(&m.old_ips)
        .bind(m.source_retained)
        .bind(m.needs_attention)
        .bind(m.source_was_running)
        .bind(m.flipped)
        .bind(m.bytes_copied)
        .bind(m.bytes_sent)
        .bind(&m.checksum)
        .bind(&m.error)
        .bind(m.initiated_by)
        .execute(&self.db)
        .await?;
        Ok(res.last_insert_id())
    }

    async fn update_vm_migration(&self, m: &VmMigration) -> DbResult<()> {
        sqlx::query(
            "UPDATE vm_migration SET target_disk_id = ?, state = ?, phase = ?, old_ips = ?, \
             source_retained = ?, needs_attention = ?, source_was_running = ?, flipped = ?, \
             bytes_copied = ?, bytes_sent = ?, checksum = ?, error = ?, \
             finished = ? WHERE id = ?",
        )
        .bind(m.target_disk_id)
        .bind(m.state)
        .bind(&m.phase)
        .bind(&m.old_ips)
        .bind(m.source_retained)
        .bind(m.needs_attention)
        .bind(m.source_was_running)
        .bind(m.flipped)
        .bind(m.bytes_copied)
        .bind(m.bytes_sent)
        .bind(&m.checksum)
        .bind(&m.error)
        .bind(m.finished)
        .bind(m.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn get_active_vm_migration(&self, vm_id: u64) -> DbResult<Option<VmMigration>> {
        Ok(
            sqlx::query_as("select * from vm_migration where vm_id = ? and state = 0")
                .bind(vm_id)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn list_vm_migrations(&self, vm_id: u64) -> DbResult<Vec<VmMigration>> {
        Ok(
            sqlx::query_as("select * from vm_migration where vm_id = ? order by id desc")
                .bind(vm_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_open_vm_migrations(&self) -> DbResult<Vec<VmMigration>> {
        Ok(sqlx::query_as(
            "select * from vm_migration where state = 0 or source_retained = 1 or needs_attention = 1 \
             order by id",
        )
        .fetch_all(&self.db)
        .await?)
    }

    async fn insert_ip_order(&self, order: &IpOrder) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO ip_order (provider, region_id, idempotency_key, country, destination, \
             prefix_len, quantity, state, provider_order_id, cost, currency, auto, requested_by, \
             approved_by, approved_at, error, ordered_at, delivered_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&order.provider)
        .bind(order.region_id)
        .bind(&order.idempotency_key)
        .bind(&order.country)
        .bind(&order.destination)
        .bind(order.prefix_len)
        .bind(order.quantity)
        .bind(order.state)
        .bind(&order.provider_order_id)
        .bind(order.cost)
        .bind(&order.currency)
        .bind(order.auto)
        .bind(order.requested_by)
        .bind(order.approved_by)
        .bind(order.approved_at)
        .bind(&order.error)
        .bind(order.ordered_at)
        .bind(order.delivered_at)
        .execute(&self.db)
        .await?;
        Ok(res.last_insert_id())
    }

    async fn get_ip_order(&self, id: u64) -> DbResult<IpOrder> {
        Ok(sqlx::query_as("select * from ip_order where id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_ip_order_by_key(&self, key: &str) -> DbResult<Option<IpOrder>> {
        Ok(
            sqlx::query_as("select * from ip_order where idempotency_key = ?")
                .bind(key)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn update_ip_order(&self, order: &IpOrder) -> DbResult<()> {
        sqlx::query(
            "UPDATE ip_order SET state = ?, quantity = ?, provider_order_id = ?, cost = ?, currency = ?, \
             approved_by = ?, approved_at = ?, error = ?, ordered_at = ?, delivered_at = ? \
             WHERE id = ?",
        )
        .bind(order.state)
        .bind(order.quantity)
        .bind(&order.provider_order_id)
        .bind(order.cost)
        .bind(&order.currency)
        .bind(order.approved_by)
        .bind(order.approved_at)
        .bind(&order.error)
        .bind(order.ordered_at)
        .bind(order.delivered_at)
        .bind(order.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn grow_ip_order_quantity(&self, id: u64, quantity: u32) -> DbResult<bool> {
        let res = sqlx::query(
            "UPDATE ip_order SET quantity = ? WHERE id = ? AND state = ? AND quantity < ?",
        )
        .bind(quantity)
        .bind(id)
        .bind(IpOrderState::AwaitingApproval)
        .bind(quantity)
        .execute(&self.db)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn transition_ip_order(
        &self,
        id: u64,
        from: IpOrderState,
        to: IpOrderState,
    ) -> DbResult<bool> {
        let res = sqlx::query("UPDATE ip_order SET state = ? WHERE id = ? AND state = ?")
            .bind(to)
            .bind(id)
            .bind(from)
            .execute(&self.db)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_ip_orders(
        &self,
        state: Option<IpOrderState>,
        region_id: Option<u64>,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<IpOrder>, u64)> {
        let rows = sqlx::query_as(
            "select * from ip_order where (? is null or state = ?) and (? is null or region_id = ?) \
             order by id desc limit ? offset ?",
        )
        .bind(state)
        .bind(state)
        .bind(region_id)
        .bind(region_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        let total: i64 = sqlx::query_scalar(
            "select count(*) from ip_order where (? is null or state = ?) and (? is null or region_id = ?)",
        )
        .bind(state)
        .bind(state)
        .bind(region_id)
        .bind(region_id)
        .fetch_one(&self.db)
        .await?;
        Ok((rows, total as u64))
    }

    async fn sum_ip_order_cost_since(&self, since: DateTime<Utc>, currency: &str) -> DbResult<u64> {
        let sum: i64 = sqlx::query_scalar(
            "select cast(coalesce(sum(cost), 0) as signed) from ip_order \
             where state in (2, 3, 4) and currency = ? and coalesce(ordered_at, created) >= ?",
        )
        .bind(currency)
        .bind(since)
        .fetch_one(&self.db)
        .await?;
        Ok(sum as u64)
    }

    async fn transform_column_batch(
        &self,
        table: &str,
        id_expr: &str,
        column: &str,
        skip_prefix: &str,
        limit: u64,
        transform: &(dyn for<'a> Fn(&'a str) -> anyhow::Result<Option<String>> + Send + Sync),
    ) -> DbResult<u64> {
        let select = format!(
            "select cast({id_expr} as char), {column} from {table} where {column} is not null and {column} != '' and {column} not like ? order by 1 limit ?"
        );
        let update =
            format!("update {table} set {column} = ? where {id_expr} = ? and {column} = ?");
        let rows: Vec<(String, String)> = sqlx::query_as(&select)
            .bind(format!("{skip_prefix}%"))
            .bind(limit)
            .fetch_all(&self.db)
            .await?;
        let mut changed = 0;
        for (id, value) in rows {
            if let Some(next) = transform(&value)? {
                let res = sqlx::query(&update)
                    .bind(next)
                    .bind(&id)
                    .bind(&value)
                    .execute(&self.db)
                    .await?;
                changed += res.rows_affected();
            }
        }
        Ok(changed)
    }

    async fn append_audit(&self, entry: NewAuditEntry) -> DbResult<AuditEntry> {
        let mut tx = self.db.begin().await?;
        let locked: Option<i64> = sqlx::query_scalar("select get_lock('lnvps_audit_log', 10)")
            .fetch_one(&mut *tx)
            .await?;
        if locked != Some(1) {
            return Err(anyhow::anyhow!("could not lock the audit log").into());
        }
        let result = async {
            let tail: Option<(u64, String)> =
                sqlx::query_as("select id, hash from audit_log order by id desc limit 1")
                    .fetch_optional(&mut *tx)
                    .await?;
            let (prev_id, prev_hash) =
                tail.unwrap_or((0, crate::audit::GENESIS_HASH.to_string()));
            let sealed = AuditEntry::seal(
                prev_id + 1,
                Utc::now().timestamp(),
                &prev_hash,
                entry,
            );
            sqlx::query(
                "insert into audit_log (id, created, actor_type, actor_id, auth_method, credential_id, ip, user_agent, action, target_type, target_id, before_summary, after_summary, request_id, prev_hash, hash) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            )
            .bind(sealed.id)
            .bind(sealed.created)
            .bind(&sealed.actor_type)
            .bind(sealed.actor_id)
            .bind(&sealed.auth_method)
            .bind(&sealed.credential_id)
            .bind(&sealed.ip)
            .bind(&sealed.user_agent)
            .bind(&sealed.action)
            .bind(&sealed.target_type)
            .bind(&sealed.target_id)
            .bind(&sealed.before_summary)
            .bind(&sealed.after_summary)
            .bind(&sealed.request_id)
            .bind(&sealed.prev_hash)
            .bind(&sealed.hash)
            .execute(&mut *tx)
            .await?;
            Ok::<_, sqlx::Error>(sealed)
        }
        .await;
        let _ = sqlx::query("select release_lock('lnvps_audit_log')")
            .execute(&mut *tx)
            .await;
        let sealed = result?;
        tx.commit().await?;
        Ok(sealed)
    }

    async fn list_audit(
        &self,
        filter: &AuditFilter,
        limit: u64,
        offset: u64,
    ) -> DbResult<Vec<AuditEntry>> {
        Ok(sqlx::query_as(
            "select * from audit_log where (? is null or actor_type = ?) and (? is null or actor_id = ?) and (? is null or action = ?) and (? is null or target_type = ?) and (? is null or target_id = ?) and (? is null or created >= ?) and (? is null or created <= ?) order by id desc limit ? offset ?",
        )
        .bind(&filter.actor_type)
        .bind(&filter.actor_type)
        .bind(filter.actor_id)
        .bind(filter.actor_id)
        .bind(&filter.action)
        .bind(&filter.action)
        .bind(&filter.target_type)
        .bind(&filter.target_type)
        .bind(&filter.target_id)
        .bind(&filter.target_id)
        .bind(filter.since)
        .bind(filter.since)
        .bind(filter.until)
        .bind(filter.until)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?)
    }

    async fn truncate_audit_ips(&self, days: u32) -> DbResult<u64> {
        let cutoff = Utc::now().timestamp() - days as i64 * 86400;
        let rows: Vec<(u64, String)> = sqlx::query_as(
            "select id, ip from audit_log where created < ? and ip is not null and ip <> '' limit 5000",
        )
        .bind(cutoff)
        .fetch_all(&self.db)
        .await?;
        let mut changed = 0;
        for (id, ip) in rows {
            let masked = crate::audit::truncate_ip(&ip);
            if masked == ip {
                continue;
            }
            let res = sqlx::query("update audit_log set ip = ? where id = ?")
                .bind(masked)
                .bind(id)
                .execute(&self.db)
                .await?;
            changed += res.rows_affected();
        }
        Ok(changed)
    }

    async fn audit_range(&self, after_id: u64, limit: u64) -> DbResult<Vec<AuditEntry>> {
        Ok(
            sqlx::query_as("select * from audit_log where id > ? order by id limit ?")
                .bind(after_id)
                .bind(limit)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn insert_ip_order_audit(
        &self,
        ip_order_id: u64,
        event: &str,
        detail: Option<&str>,
        actor_user_id: Option<u64>,
    ) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO ip_order_audit (ip_order_id, event, detail, actor_user_id) VALUES (?, ?, ?, ?)",
        )
        .bind(ip_order_id)
        .bind(event)
        .bind(detail)
        .bind(actor_user_id)
        .execute(&self.db)
        .await?;
        Ok(res.last_insert_id())
    }

    async fn list_ip_order_audit(&self, ip_order_id: u64) -> DbResult<Vec<IpOrderAudit>> {
        Ok(
            sqlx::query_as("select * from ip_order_audit where ip_order_id = ? order by id")
                .bind(ip_order_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn insert_ip_order_range(
        &self,
        ip_order_id: u64,
        ip_range_id: u64,
        cidr: &str,
    ) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO ip_order_range (ip_order_id, ip_range_id, cidr) VALUES (?, ?, ?)",
        )
        .bind(ip_order_id)
        .bind(ip_range_id)
        .bind(cidr)
        .execute(&self.db)
        .await?;
        Ok(res.last_insert_id())
    }

    async fn list_ip_order_ranges_for_order(
        &self,
        ip_order_id: u64,
    ) -> DbResult<Vec<IpOrderRange>> {
        Ok(
            sqlx::query_as("select * from ip_order_range where ip_order_id = ? order by id")
                .bind(ip_order_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_ip_order_ranges(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<IpOrderRange>, u64)> {
        let rows = sqlx::query_as("select * from ip_order_range order by id desc limit ? offset ?")
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db)
            .await?;
        let total: i64 = sqlx::query_scalar("select count(*) from ip_order_range")
            .fetch_one(&self.db)
            .await?;
        Ok((rows, total as u64))
    }

    async fn get_ip_order_range_by_range(
        &self,
        ip_range_id: u64,
    ) -> DbResult<Option<IpOrderRange>> {
        Ok(
            sqlx::query_as("select * from ip_order_range where ip_range_id = ?")
                .bind(ip_range_id)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn mark_ip_order_range_released(&self, id: u64) -> DbResult<()> {
        sqlx::query("update ip_order_range set released_at = current_timestamp where id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn insert_ip_range(&self, range: &IpRange) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO ip_range (cidr, gateway, enabled, region_id, reverse_zone_id, access_policy_id, \
             allocation_mode, use_full_range, forward_dns_server_id, reverse_dns_server_id, forward_zone_id) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&range.cidr)
        .bind(&range.gateway)
        .bind(range.enabled)
        .bind(range.region_id)
        .bind(&range.reverse_zone_id)
        .bind(range.access_policy_id)
        .bind(range.allocation_mode as u16)
        .bind(range.use_full_range)
        .bind(range.forward_dns_server_id)
        .bind(range.reverse_dns_server_id)
        .bind(&range.forward_zone_id)
        .execute(&self.db)
        .await?;
        Ok(res.last_insert_id())
    }

    async fn get_ip_range_by_cidr(&self, cidr: &str) -> DbResult<Option<IpRange>> {
        Ok(sqlx::query_as("select * from ip_range where cidr = ?")
            .bind(cidr)
            .fetch_optional(&self.db)
            .await?)
    }

    async fn set_ip_range_enabled(&self, id: u64, enabled: bool) -> DbResult<()> {
        sqlx::query("update ip_range set enabled = ? where id = ?")
            .bind(enabled)
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn get_cost_plan(&self, id: u64) -> DbResult<VmCostPlan> {
        Ok(sqlx::query_as("select * from vm_cost_plan where id=?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_cost_plans(&self) -> DbResult<Vec<VmCostPlan>> {
        Ok(
            sqlx::query_as("select * from vm_cost_plan order by created desc")
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_cost_plans_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<VmCostPlan>, u64)> {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vm_cost_plan")
            .fetch_one(&self.db)
            .await?;
        let rows =
            sqlx::query_as("SELECT * FROM vm_cost_plan ORDER BY created DESC LIMIT ? OFFSET ?")
                .bind(limit)
                .bind(offset)
                .fetch_all(&self.db)
                .await?;
        Ok((rows, total as u64))
    }

    async fn insert_cost_plan(&self, cost_plan: &VmCostPlan) -> DbResult<u64> {
        Ok(sqlx::query("insert into vm_cost_plan(name,created,amount,currency,interval_amount,interval_type) values(?,?,?,?,?,?) returning id")
            .bind(&cost_plan.name)
            .bind(cost_plan.created)
            .bind(cost_plan.amount)
            .bind(&cost_plan.currency)
            .bind(cost_plan.interval_amount)
            .bind(cost_plan.interval_type)
            .fetch_one(&self.db)
            .await?
            .try_get(0)?)
    }

    async fn update_cost_plan(&self, cost_plan: &VmCostPlan) -> DbResult<()> {
        sqlx::query("update vm_cost_plan set name=?,amount=?,currency=?,interval_amount=?,interval_type=? where id=?")
            .bind(&cost_plan.name)
            .bind(cost_plan.amount)
            .bind(&cost_plan.currency)
            .bind(cost_plan.interval_amount)
            .bind(cost_plan.interval_type)
            .bind(cost_plan.id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn delete_cost_plan(&self, id: u64) -> DbResult<()> {
        sqlx::query("delete from vm_cost_plan where id=?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn get_vm_template(&self, id: u64) -> DbResult<VmTemplate> {
        Ok(sqlx::query_as("select * from vm_template where id=?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_vm_templates(&self) -> DbResult<Vec<VmTemplate>> {
        Ok(
            sqlx::query_as("select * from vm_template where enabled = 1")
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_vm_templates_all(&self) -> DbResult<Vec<VmTemplate>> {
        Ok(sqlx::query_as("select * from vm_template")
            .fetch_all(&self.db)
            .await?)
    }

    async fn insert_vm_template(&self, template: &VmTemplate) -> DbResult<u64> {
        Ok(sqlx::query("insert into vm_template(name,enabled,created,expires,cpu,cpu_mfg,cpu_arch,cpu_features,memory,disk_size,disk_type,disk_interface,cost_plan_id,region_id,ip4_count,ip6_count,disk_iops_read,disk_iops_write,disk_mbps_read,disk_mbps_write,network_mbps,cpu_limit,transfer_gb) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) returning id")
            .bind(&template.name)
            .bind(template.enabled)
            .bind(template.created)
            .bind(template.expires)
            .bind(template.cpu)
            .bind(&template.cpu_mfg)
            .bind(&template.cpu_arch)
            .bind(&template.cpu_features)
            .bind(template.memory)
            .bind(template.disk_size)
            .bind(template.disk_type)
            .bind(template.disk_interface)
            .bind(template.cost_plan_id)
            .bind(template.region_id)
            .bind(template.ip4_count)
            .bind(template.ip6_count)
            .bind(template.disk_iops_read)
            .bind(template.disk_iops_write)
            .bind(template.disk_mbps_read)
            .bind(template.disk_mbps_write)
            .bind(template.network_mbps)
            .bind(template.cpu_limit)
            .bind(template.transfer_gb)
            .fetch_one(&self.db)
            .await?
            .try_get(0)?)
    }

    async fn get_vm_traffic_sample(&self, vm_id: u64) -> DbResult<Option<VmTrafficSample>> {
        Ok(
            sqlx::query_as("select * from vm_traffic_sample where vm_id=?")
                .bind(vm_id)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn upsert_vm_traffic_sample(
        &self,
        vm_id: u64,
        bytes_in: u64,
        bytes_out: u64,
    ) -> DbResult<()> {
        sqlx::query(
            "insert into vm_traffic_sample(vm_id,last_bytes_in,last_bytes_out,sampled) \
             values(?,?,?,current_timestamp) \
             on duplicate key update last_bytes_in=values(last_bytes_in), \
             last_bytes_out=values(last_bytes_out), sampled=current_timestamp",
        )
        .bind(vm_id)
        .bind(bytes_in)
        .bind(bytes_out)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn add_vm_traffic(
        &self,
        vm_id: u64,
        day: NaiveDate,
        bytes_in: u64,
        bytes_out: u64,
    ) -> DbResult<()> {
        // The addition happens in SQL so concurrent writers (the worker and a
        // backfill, or two workers) cannot lose an increment to a read-modify-
        // write race.
        sqlx::query(
            "insert into vm_traffic_daily(vm_id,day,bytes_in,bytes_out) values(?,?,?,?) \
             on duplicate key update bytes_in=bytes_in+values(bytes_in), \
             bytes_out=bytes_out+values(bytes_out)",
        )
        .bind(vm_id)
        .bind(day)
        .bind(bytes_in)
        .bind(bytes_out)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn list_vm_traffic(
        &self,
        vm_id: u64,
        start: NaiveDate,
        end: NaiveDate,
    ) -> DbResult<Vec<VmTrafficDaily>> {
        Ok(sqlx::query_as(
            "select vm_id,day,bytes_in,bytes_out from vm_traffic_daily \
             where vm_id=? and day between ? and ? order by day asc",
        )
        .bind(vm_id)
        .bind(start)
        .bind(end)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_vm_traffic_totals(
        &self,
        start: NaiveDate,
        end: NaiveDate,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<VmTrafficTotal>, u64)> {
        // Joined to `vm` rather than left-joined: a traffic row whose VM has
        // been purged cannot be attributed to anyone, and the delete paths
        // remove those rows anyway.
        let rows: Vec<VmTrafficTotal> = sqlx::query_as(
            "select t.vm_id, v.user_id, \
             cast(sum(t.bytes_in) as unsigned) as bytes_in, \
             cast(sum(t.bytes_out) as unsigned) as bytes_out \
             from vm_traffic_daily t join vm v on v.id = t.vm_id \
             where t.day between ? and ? \
             group by t.vm_id, v.user_id \
             order by bytes_out desc, t.vm_id asc limit ? offset ?",
        )
        .bind(start)
        .bind(end)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        // Counting VMs, not rows: the grouped query collapses each VM's days
        // into one entry, so a `count(*)` over the raw table would overstate
        // the total by roughly the number of days in the range.
        let total: (i64,) = sqlx::query_as(
            "select count(distinct t.vm_id) from vm_traffic_daily t \
             join vm v on v.id = t.vm_id where t.day between ? and ?",
        )
        .bind(start)
        .bind(end)
        .fetch_one(&self.db)
        .await?;

        Ok((rows, total.0 as u64))
    }

    async fn list_vm_traffic_totals_by_vms(
        &self,
        vm_ids: &[u64],
        start: NaiveDate,
        end: NaiveDate,
    ) -> DbResult<Vec<VmTrafficTotal>> {
        if vm_ids.is_empty() {
            return Ok(vec![]);
        }
        // Same CAST/COALESCE reasoning as `get_vm_traffic_total`; `user_id` is
        // joined in so the row is self-describing, matching `VmTrafficTotal`.
        let mut query = sqlx::QueryBuilder::new(
            "select t.vm_id, v.user_id, \
             cast(coalesce(sum(t.bytes_in), 0) as unsigned) as bytes_in, \
             cast(coalesce(sum(t.bytes_out), 0) as unsigned) as bytes_out \
             from vm_traffic_daily t inner join vm v on v.id = t.vm_id \
             where t.day between ",
        );
        query.push_bind(start);
        query.push(" and ");
        query.push_bind(end);
        query.push(" and t.vm_id in (");
        let mut separated = query.separated(", ");
        for id in vm_ids {
            separated.push_bind(id);
        }
        query.push(") group by t.vm_id, v.user_id");
        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn get_vm_traffic_total(
        &self,
        vm_id: u64,
        start: NaiveDate,
        end: NaiveDate,
    ) -> DbResult<(u64, u64)> {
        // COALESCE because a VM with no rows in the range must read as zero
        // rather than NULL, and CAST because SUM() over an integer column is
        // DECIMAL, which does not decode into u64.
        //
        // The CAST has to be the *outer* call: COALESCE takes the aggregate
        // type of its arguments, so `coalesce(cast(...), 0)` widens straight
        // back to DECIMAL and fails to decode at runtime.
        let row: (u64, u64) = sqlx::query_as(
            "select cast(coalesce(sum(bytes_in), 0) as unsigned), \
             cast(coalesce(sum(bytes_out), 0) as unsigned) \
             from vm_traffic_daily where vm_id=? and day between ? and ?",
        )
        .bind(vm_id)
        .bind(start)
        .bind(end)
        .fetch_one(&self.db)
        .await?;
        Ok(row)
    }

    async fn list_vms(&self) -> DbResult<Vec<Vm>> {
        Ok(sqlx::query_as("select * from vm where deleted = 0")
            .fetch_all(&self.db)
            .await?)
    }

    async fn list_vms_on_host(&self, host_id: u64) -> DbResult<Vec<Vm>> {
        Ok(
            sqlx::query_as("select * from vm where deleted = 0 and host_id = ?")
                .bind(host_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn count_active_vms_on_host(&self, host_id: u64) -> DbResult<u64> {
        let result: (i64,) =
            sqlx::query_as("select count(*) from vm where deleted = 0 and host_id = ?")
                .bind(host_id)
                .fetch_one(&self.db)
                .await?;
        Ok(result.0 as u64)
    }

    async fn list_expired_vms(&self) -> DbResult<Vec<Vm>> {
        // Expired VMs are those whose subscription has expired
        Ok(sqlx::query_as(
            "SELECT v.* FROM vm v \
             INNER JOIN subscription_line_item sli ON sli.id = v.subscription_line_item_id \
             INNER JOIN subscription s ON s.id = sli.subscription_id \
             WHERE v.deleted = 0 AND s.expires < NOW()",
        )
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_active_vms(&self) -> DbResult<Vec<Vm>> {
        // Active VMs are non-deleted VMs whose subscription has been set up
        // (paid at least once). Currently-expired VMs are included (a lapsed
        // customer VM that hasn't been purged); never-paid pending orders
        // (is_setup = 0) are excluded.
        Ok(sqlx::query_as(
            "SELECT v.* FROM vm v \
             INNER JOIN subscription_line_item sli ON sli.id = v.subscription_line_item_id \
             INNER JOIN subscription s ON s.id = sli.subscription_id \
             WHERE v.deleted = 0 AND s.is_setup = 1",
        )
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_user_vms(&self, id: u64) -> DbResult<Vec<Vm>> {
        Ok(
            sqlx::query_as("select * from vm where user_id = ? and deleted = 0")
                .bind(id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn get_vm(&self, vm_id: u64) -> DbResult<Vm> {
        Ok(sqlx::query_as("select * from vm where id = ?")
            .bind(vm_id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_vms_by_mac(&self, mac_address: &str) -> DbResult<Vec<Vm>> {
        Ok(
            sqlx::query_as("select * from vm where deleted = 0 and mac_address = ?")
                .bind(mac_address)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn insert_vm(&self, vm: &Vm) -> DbResult<u64> {
        Ok(sqlx::query("insert into vm(host_id,user_id,image_id,template_id,custom_template_id,subscription_line_item_id,ssh_key_id,disk_id,mac_address,ref_code,user_data) values(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) returning id")
            .bind(vm.host_id)
            .bind(vm.user_id)
            .bind(vm.image_id)
            .bind(vm.template_id)
            .bind(vm.custom_template_id)
            .bind(vm.subscription_line_item_id)
            .bind(vm.ssh_key_id)
            .bind(vm.disk_id)
            .bind(&vm.mac_address)
            .bind(&vm.ref_code)
            .bind(&vm.user_data)
            .fetch_one(&self.db)
            .await?
            .try_get(0)?)
    }

    async fn insert_vm_with_id(&self, vm: &Vm) -> DbResult<u64> {
        sqlx::query("insert into vm(id,host_id,user_id,image_id,template_id,custom_template_id,subscription_line_item_id,ssh_key_id,disk_id,mac_address,ref_code,user_data) values(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(vm.id)
            .bind(vm.host_id)
            .bind(vm.user_id)
            .bind(vm.image_id)
            .bind(vm.template_id)
            .bind(vm.custom_template_id)
            .bind(vm.subscription_line_item_id)
            .bind(vm.ssh_key_id)
            .bind(vm.disk_id)
            .bind(&vm.mac_address)
            .bind(&vm.ref_code)
            .bind(&vm.user_data)
            .execute(&self.db)
            .await?;
        Ok(vm.id)
    }

    async fn delete_vm(&self, vm_id: u64) -> DbResult<()> {
        sqlx::query("update vm set deleted = 1, ssh_key_id = null, user_data = case when user_data is null then null else ? end where id = ?")
            .bind(EncryptedString::new(String::new()))
            .bind(vm_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn hard_delete_vm(&self, vm_id: u64) -> DbResult<()> {
        let mut tx = self.db.begin().await?;

        // Resolve the VM's subscription (via its line item) before we delete the
        // VM row, so we can clean up the subscription and its payment history.
        let subscription_id: Option<u64> = sqlx::query_scalar(
            "select li.subscription_id from vm v \
             join subscription_line_item li on li.id = v.subscription_line_item_id \
             where v.id = ?",
        )
        .bind(vm_id)
        .fetch_optional(&mut *tx)
        .await?;

        // Remove rows that reference the VM directly.
        sqlx::query("delete from vm_history where vm_id = ?")
            .bind(vm_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("delete from vm_firewall_rule where vm_id = ?")
            .bind(vm_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("delete from vm_ip_assignment where vm_id = ?")
            .bind(vm_id)
            .execute(&mut *tx)
            .await?;
        // vm_traffic_daily and vm_traffic_sample are not listed here: they
        // cascade on the VM delete below.

        // Delete the VM row itself (frees the FK to subscription_line_item).
        sqlx::query("delete from vm where id = ?")
            .bind(vm_id)
            .execute(&mut *tx)
            .await?;

        // Delete the VM's subscription. subscription_payment has no ON DELETE
        // CASCADE so it must be cleared first; subscription_line_item does
        // cascade, so deleting the subscription removes the line items.
        if let Some(subscription_id) = subscription_id {
            record_onchain_address_owners(&mut tx, subscription_id, Some(vm_id)).await?;
            sqlx::query("delete from subscription_payment where subscription_id = ?")
                .bind(subscription_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("delete from subscription where id = ?")
                .bind(subscription_id)
                .execute(&mut *tx)
                .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    async fn list_deleted_never_paid_vm_ids(&self) -> DbResult<Vec<u64>> {
        Ok(sqlx::query_scalar(
            "select v.id from vm v \
             join subscription_line_item li on li.id = v.subscription_line_item_id \
             join subscription s on s.id = li.subscription_id \
             where v.deleted = 1 and s.is_setup = 0",
        )
        .fetch_all(&self.db)
        .await?)
    }

    async fn update_vm(&self, vm: &Vm) -> DbResult<()> {
        sqlx::query(
            "update vm set image_id=?,template_id=?,custom_template_id=?,subscription_line_item_id=?,ssh_key_id=?,disk_id=?,mac_address=?,disabled=?,fw_policy_in=?,fw_policy_out=?,admin_notes=? where id=?",
        )
            .bind(vm.image_id)
            .bind(vm.template_id)
            .bind(vm.custom_template_id)
            .bind(vm.subscription_line_item_id)
            .bind(vm.ssh_key_id)
            .bind(vm.disk_id)
            .bind(&vm.mac_address)
            .bind(vm.disabled)
            .bind(vm.fw_policy_in)
            .bind(vm.fw_policy_out)
            .bind(&vm.admin_notes)
            .bind(vm.id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn update_vm_host(&self, vm_id: u64, host_id: u64, disk_id: u64) -> DbResult<()> {
        sqlx::query("update vm set host_id=?,disk_id=? where id=?")
            .bind(host_id)
            .bind(disk_id)
            .bind(vm_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn set_vm_ssh_host_keys(&self, vm_id: u64, keys: Option<&str>) -> DbResult<()> {
        sqlx::query("update vm set ssh_host_keys=? where id=?")
            .bind(keys)
            .bind(vm_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn set_vm_desired_running(&self, vm_id: u64, desired: bool) -> DbResult<()> {
        sqlx::query("update vm set desired_running=? where id=?")
            .bind(desired)
            .bind(vm_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn get_vm_by_line_item(&self, line_item_id: u64) -> DbResult<Vm> {
        Ok(
            sqlx::query_as("SELECT * FROM vm WHERE subscription_line_item_id = ? AND deleted = 0")
                .bind(line_item_id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn get_vm_by_line_item_including_deleted(&self, line_item_id: u64) -> DbResult<Vm> {
        Ok(sqlx::query_as(
            "SELECT * FROM vm WHERE subscription_line_item_id = ? ORDER BY deleted ASC, id DESC LIMIT 1",
        )
        .bind(line_item_id)
        .fetch_one(&self.db)
        .await?)
    }

    async fn list_vms_by_line_items(&self, line_item_ids: &[u64]) -> DbResult<Vec<Vm>> {
        if line_item_ids.is_empty() {
            return Ok(vec![]);
        }
        let mut query = sqlx::QueryBuilder::new(
            "SELECT * FROM vm WHERE deleted = 0 AND subscription_line_item_id IN (",
        );
        let mut separated = query.separated(", ");
        for id in line_item_ids {
            separated.push_bind(id);
        }
        query.push(")");
        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn get_vm_by_subscription(&self, subscription_id: u64) -> DbResult<Vm> {
        Ok(sqlx::query_as(
            "SELECT v.* FROM vm v \
             INNER JOIN subscription_line_item sli ON sli.id = v.subscription_line_item_id \
             WHERE sli.subscription_id = ? \
               AND sli.subscription_type = 3 \
             LIMIT 1",
        )
        .bind(subscription_id)
        .fetch_one(&self.db)
        .await?)
    }

    async fn list_vm_subscription_payments(
        &self,
        vm_id: u64,
    ) -> DbResult<Vec<SubscriptionPayment>> {
        Ok(sqlx::query_as(
            "SELECT sp.* FROM subscription_payment sp \
             INNER JOIN subscription_line_item sli ON sli.subscription_id = sp.subscription_id \
             INNER JOIN vm v ON v.subscription_line_item_id = sli.id \
             WHERE v.id = ? \
             ORDER BY sp.created DESC",
        )
        .bind(vm_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_pending_vm_subscription_payments(
        &self,
        vm_id: u64,
    ) -> DbResult<Vec<SubscriptionPayment>> {
        Ok(sqlx::query_as(
            "SELECT sp.* FROM subscription_payment sp \
             INNER JOIN subscription_line_item sli ON sli.subscription_id = sp.subscription_id \
             INNER JOIN vm v ON v.subscription_line_item_id = sli.id \
             WHERE v.id = ? AND sp.is_paid = 0 AND sp.expires > NOW() \
             ORDER BY sp.created DESC",
        )
        .bind(vm_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_vm_subscription_payments_paginated(
        &self,
        vm_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<Vec<SubscriptionPayment>> {
        Ok(sqlx::query_as(
            "SELECT sp.* FROM subscription_payment sp \
             INNER JOIN subscription_line_item sli ON sli.subscription_id = sp.subscription_id \
             INNER JOIN vm v ON v.subscription_line_item_id = sli.id \
             WHERE v.id = ? \
             ORDER BY sp.created DESC \
             LIMIT ? OFFSET ?",
        )
        .bind(vm_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?)
    }

    async fn count_vm_subscription_payments(&self, vm_id: u64) -> DbResult<u64> {
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM subscription_payment sp \
             INNER JOIN subscription_line_item sli ON sli.subscription_id = sp.subscription_id \
             INNER JOIN vm v ON v.subscription_line_item_id = sli.id \
             WHERE v.id = ?",
        )
        .bind(vm_id)
        .fetch_one(&self.db)
        .await?;
        Ok(row.0 as u64)
    }

    async fn insert_vm_ip_assignment(&self, ip_assignment: &VmIpAssignment) -> DbResult<u64> {
        Ok(sqlx::query(
            "insert into vm_ip_assignment(vm_id,ip_range_id,ip,arp_ref,dns_forward,dns_forward_ref,dns_reverse,dns_reverse_ref) values(?,?,?,?,?,?,?,?) returning id",
        )
            .bind(ip_assignment.vm_id)
            .bind(ip_assignment.ip_range_id)
            .bind(&ip_assignment.ip)
            .bind(&ip_assignment.arp_ref)
            .bind(&ip_assignment.dns_forward)
            .bind(&ip_assignment.dns_forward_ref)
            .bind(&ip_assignment.dns_reverse)
            .bind(&ip_assignment.dns_reverse_ref)
            .fetch_one(&self.db)
            .await?
            .try_get(0)?)
    }

    async fn update_vm_ip_assignment(&self, ip_assignment: &VmIpAssignment) -> DbResult<()> {
        sqlx::query(
            "update vm_ip_assignment set arp_ref = ?, dns_forward = ?, dns_forward_ref = ?, dns_reverse = ?, dns_reverse_ref = ? where id = ?",
        )
            .bind(&ip_assignment.arp_ref)
            .bind(&ip_assignment.dns_forward)
            .bind(&ip_assignment.dns_forward_ref)
            .bind(&ip_assignment.dns_reverse)
            .bind(&ip_assignment.dns_reverse_ref)
            .bind(ip_assignment.id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn list_vm_ip_assignments(&self, vm_id: u64) -> DbResult<Vec<VmIpAssignment>> {
        Ok(
            sqlx::query_as("select * from vm_ip_assignment where vm_id = ? and deleted = 0")
                .bind(vm_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_vm_ip_assignments_by_vms(&self, vm_ids: &[u64]) -> DbResult<Vec<VmIpAssignment>> {
        if vm_ids.is_empty() {
            return Ok(vec![]);
        }
        let mut query = sqlx::QueryBuilder::new(
            "select * from vm_ip_assignment where deleted = 0 and vm_id in (",
        );
        let mut separated = query.separated(", ");
        for id in vm_ids {
            separated.push_bind(id);
        }
        query.push(")");
        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn list_vm_ip_assignments_in_range(
        &self,
        range_id: u64,
    ) -> DbResult<Vec<VmIpAssignment>> {
        Ok(
            sqlx::query_as("select * from vm_ip_assignment where ip_range_id = ? and deleted = 0")
                .bind(range_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn delete_vm_ip_assignments_by_vm_id(&self, vm_id: u64) -> DbResult<()> {
        sqlx::query("update vm_ip_assignment set deleted = 1 where vm_id = ?")
            .bind(vm_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn hard_delete_vm_ip_assignments_by_vm_id(&self, vm_id: u64) -> DbResult<()> {
        sqlx::query("delete from vm_ip_assignment where vm_id = ?")
            .bind(vm_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn hard_delete_vm_ip_assignment(&self, assignment_id: u64) -> DbResult<()> {
        sqlx::query("delete from vm_ip_assignment where id = ?")
            .bind(assignment_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn delete_vm_ip_assignment(&self, assignment_id: u64) -> DbResult<()> {
        sqlx::query("update vm_ip_assignment set deleted = 1 where id = ?")
            .bind(assignment_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn insert_vm_firewall_rule(&self, rule: &VmFirewallRule) -> DbResult<u64> {
        Ok(sqlx::query(
            "insert into vm_firewall_rule(vm_id,priority,direction,protocol,action,src_cidr,dst_port_start,dst_port_end,enabled) values(?,?,?,?,?,?,?,?,?) returning id",
        )
            .bind(rule.vm_id)
            .bind(rule.priority)
            .bind(rule.direction)
            .bind(rule.protocol)
            .bind(rule.action)
            .bind(&rule.src_cidr)
            .bind(rule.dst_port_start)
            .bind(rule.dst_port_end)
            .bind(rule.enabled)
            .fetch_one(&self.db)
            .await?
            .try_get(0)?)
    }

    async fn list_vm_extra_allowed_ips(&self, vm_id: u64) -> DbResult<Vec<VmExtraAllowedIp>> {
        Ok(
            sqlx::query_as("select * from vm_extra_allowed_ip where vm_id = ? order by id")
                .bind(vm_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn insert_vm_extra_allowed_ip(&self, entry: &VmExtraAllowedIp) -> DbResult<u64> {
        Ok(sqlx::query(
            "insert into vm_extra_allowed_ip(vm_id, ip, comment) values(?, ?, ?) returning id",
        )
        .bind(entry.vm_id)
        .bind(&entry.ip)
        .bind(&entry.comment)
        .fetch_one(&self.db)
        .await?
        .try_get(0)?)
    }

    async fn delete_vm_extra_allowed_ip(&self, vm_id: u64, id: u64) -> DbResult<()> {
        let res = sqlx::query("delete from vm_extra_allowed_ip where id = ? and vm_id = ?")
            .bind(id)
            .bind(vm_id)
            .execute(&self.db)
            .await?;
        if res.rows_affected() == 0 {
            return Err(sqlx::Error::RowNotFound.into());
        }
        Ok(())
    }

    async fn get_vm_firewall_rule(&self, rule_id: u64) -> DbResult<VmFirewallRule> {
        Ok(
            sqlx::query_as("select * from vm_firewall_rule where id = ?")
                .bind(rule_id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn list_vm_firewall_rules(&self, vm_id: u64) -> DbResult<Vec<VmFirewallRule>> {
        Ok(sqlx::query_as(
            "select * from vm_firewall_rule where vm_id = ? order by priority asc, id asc",
        )
        .bind(vm_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn update_vm_firewall_rule(&self, rule: &VmFirewallRule) -> DbResult<()> {
        sqlx::query(
            "update vm_firewall_rule set priority=?, direction=?, protocol=?, action=?, src_cidr=?, dst_port_start=?, dst_port_end=?, enabled=? where id=?",
        )
            .bind(rule.priority)
            .bind(rule.direction)
            .bind(rule.protocol)
            .bind(rule.action)
            .bind(&rule.src_cidr)
            .bind(rule.dst_port_start)
            .bind(rule.dst_port_end)
            .bind(rule.enabled)
            .bind(rule.id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn delete_vm_firewall_rule(&self, rule_id: u64) -> DbResult<()> {
        sqlx::query("delete from vm_firewall_rule where id = ?")
            .bind(rule_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn update_vm_firewall_policy(
        &self,
        vm_id: u64,
        policy_in: Option<VmFirewallPolicy>,
        policy_out: Option<VmFirewallPolicy>,
    ) -> DbResult<()> {
        sqlx::query("update vm set fw_policy_in=?, fw_policy_out=? where id=?")
            .bind(policy_in)
            .bind(policy_out)
            .bind(vm_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn list_custom_pricing(&self, region_id: u64) -> DbResult<Vec<VmCustomPricing>> {
        Ok(
            sqlx::query_as("select * from vm_custom_pricing where region_id = ?")
                .bind(region_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_all_custom_pricing(&self) -> DbResult<Vec<VmCustomPricing>> {
        Ok(sqlx::query_as("select * from vm_custom_pricing")
            .fetch_all(&self.db)
            .await?)
    }

    async fn list_custom_pricing_paginated(
        &self,
        region_id: Option<u64>,
        enabled: Option<bool>,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<VmCustomPricing>, u64)> {
        // Build WHERE clauses dynamically
        let mut conditions = Vec::new();
        if region_id.is_some() {
            conditions.push("region_id = ?");
        }
        if enabled.is_some() {
            conditions.push("enabled = ?");
        }
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };

        let count_sql = format!("SELECT COUNT(*) FROM vm_custom_pricing {}", where_clause);
        let data_sql = format!(
            "SELECT * FROM vm_custom_pricing {} ORDER BY id DESC LIMIT ? OFFSET ?",
            where_clause
        );

        // Build and execute count query
        let mut count_q = sqlx::query_scalar(&count_sql);
        if let Some(r) = region_id {
            count_q = count_q.bind(r);
        }
        if let Some(e) = enabled {
            count_q = count_q.bind(e);
        }
        let total: i64 = count_q.fetch_one(&self.db).await?;

        // Build and execute data query
        let mut data_q = sqlx::query_as(&data_sql);
        if let Some(r) = region_id {
            data_q = data_q.bind(r);
        }
        if let Some(e) = enabled {
            data_q = data_q.bind(e);
        }
        data_q = data_q.bind(limit).bind(offset);
        let rows = data_q.fetch_all(&self.db).await?;

        Ok((rows, total as u64))
    }

    async fn get_custom_pricing(&self, id: u64) -> DbResult<VmCustomPricing> {
        Ok(sqlx::query_as("select * from vm_custom_pricing where id=?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_custom_vm_template(&self, id: u64) -> DbResult<VmCustomTemplate> {
        Ok(
            sqlx::query_as("select * from vm_custom_template where id=?")
                .bind(id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn list_custom_vm_templates_by_ids(
        &self,
        ids: &[u64],
    ) -> DbResult<Vec<VmCustomTemplate>> {
        if ids.is_empty() {
            return Ok(vec![]);
        }
        let mut query = sqlx::QueryBuilder::new("select * from vm_custom_template where id in (");
        let mut separated = query.separated(", ");
        for id in ids {
            separated.push_bind(id);
        }
        query.push(")");
        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn insert_custom_vm_template(&self, template: &VmCustomTemplate) -> DbResult<u64> {
        Ok(sqlx::query("insert into vm_custom_template(cpu,memory,disk_size,disk_type,disk_interface,pricing_id,ip4_count,ip6_count,cpu_mfg,cpu_arch,cpu_features,disk_iops_read,disk_iops_write,disk_mbps_read,disk_mbps_write,network_mbps,cpu_limit,transfer_gb,firewall_rule_limit) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) returning id")
            .bind(template.cpu)
            .bind(template.memory)
            .bind(template.disk_size)
            .bind(template.disk_type)
            .bind(template.disk_interface)
            .bind(template.pricing_id)
            .bind(template.ip4_count)
            .bind(template.ip6_count)
            .bind(&template.cpu_mfg)
            .bind(&template.cpu_arch)
            .bind(&template.cpu_features)
            .bind(template.disk_iops_read)
            .bind(template.disk_iops_write)
            .bind(template.disk_mbps_read)
            .bind(template.disk_mbps_write)
            .bind(template.network_mbps)
            .bind(template.cpu_limit)
            .bind(template.transfer_gb)
            .bind(template.firewall_rule_limit)
            .fetch_one(&self.db)
            .await?
            .try_get(0)?)
    }

    async fn update_custom_vm_template(&self, template: &VmCustomTemplate) -> DbResult<()> {
        sqlx::query("update vm_custom_template set cpu=?, memory=?, disk_size=?, disk_type=?, disk_interface=?, pricing_id=?, ip4_count=?, ip6_count=?, cpu_mfg=?, cpu_arch=?, cpu_features=?, disk_iops_read=?, disk_iops_write=?, disk_mbps_read=?, disk_mbps_write=?, network_mbps=?, cpu_limit=?, transfer_gb=?, firewall_rule_limit=? where id=?")
            .bind(template.cpu)
            .bind(template.memory)
            .bind(template.disk_size)
            .bind(template.disk_type)
            .bind(template.disk_interface)
            .bind(template.pricing_id)
            .bind(template.ip4_count)
            .bind(template.ip6_count)
            .bind(&template.cpu_mfg)
            .bind(&template.cpu_arch)
            .bind(&template.cpu_features)
            .bind(template.disk_iops_read)
            .bind(template.disk_iops_write)
            .bind(template.disk_mbps_read)
            .bind(template.disk_mbps_write)
            .bind(template.network_mbps)
            .bind(template.cpu_limit)
            .bind(template.transfer_gb)
            .bind(template.firewall_rule_limit)
            .bind(template.id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn delete_orphaned_custom_vm_templates(&self) -> DbResult<u64> {
        // `custom_template_id IS NOT NULL` in the subquery keeps `NOT IN` from
        // being poisoned by NULLs (which would make it match no rows).
        let res = sqlx::query(
            "delete from vm_custom_template \
             where id not in (select custom_template_id from vm where custom_template_id is not null)",
        )
        .execute(&self.db)
        .await?;
        Ok(res.rows_affected())
    }

    async fn list_custom_pricing_disk(
        &self,
        pricing_id: u64,
    ) -> DbResult<Vec<VmCustomPricingDisk>> {
        Ok(
            sqlx::query_as("select * from vm_custom_pricing_disk where pricing_id=?")
                .bind(pricing_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn get_router(&self, router_id: u64) -> DbResult<Router> {
        Ok(sqlx::query_as("select * from router where id=?")
            .bind(router_id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_routers(&self) -> DbResult<Vec<Router>> {
        Ok(sqlx::query_as("select * from router")
            .fetch_all(&self.db)
            .await?)
    }

    async fn get_dns_server(&self, dns_server_id: u64) -> DbResult<DnsServer> {
        Ok(sqlx::query_as("select * from dns_server where id=?")
            .bind(dns_server_id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_dns_servers(&self) -> DbResult<Vec<DnsServer>> {
        Ok(sqlx::query_as("select * from dns_server")
            .fetch_all(&self.db)
            .await?)
    }

    async fn list_dns_servers_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<DnsServer>, u64)> {
        let servers = sqlx::query_as::<_, DnsServer>(
            "SELECT * FROM dns_server ORDER BY name LIMIT ? OFFSET ?",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        let total: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM dns_server")
            .fetch_one(&self.db)
            .await?;

        Ok((servers, total.0 as u64))
    }

    async fn insert_dns_server(&self, dns_server: &DnsServer) -> DbResult<u64> {
        let result = sqlx::query(
            "INSERT INTO dns_server (name, enabled, kind, url, token) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&dns_server.name)
        .bind(dns_server.enabled)
        .bind(dns_server.kind)
        .bind(&dns_server.url)
        .bind(&dns_server.token)
        .execute(&self.db)
        .await?;

        Ok(result.last_insert_id())
    }

    async fn update_dns_server(&self, dns_server: &DnsServer) -> DbResult<()> {
        sqlx::query(
            "UPDATE dns_server SET name = ?, enabled = ?, kind = ?, url = ?, token = ? WHERE id = ?",
        )
        .bind(&dns_server.name)
        .bind(dns_server.enabled)
        .bind(dns_server.kind)
        .bind(&dns_server.url)
        .bind(&dns_server.token)
        .bind(dns_server.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn delete_dns_server(&self, dns_server_id: u64) -> DbResult<()> {
        let count = self.count_dns_server_ip_ranges(dns_server_id).await?;
        if count > 0 {
            return Err(DbError::Source(
                anyhow!(
                    "Cannot delete DNS server: {} IP ranges are using this DNS server",
                    count
                )
                .into_boxed_dyn_error(),
            ));
        }

        sqlx::query("DELETE FROM dns_server WHERE id = ?")
            .bind(dns_server_id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn count_dns_server_ip_ranges(&self, dns_server_id: u64) -> DbResult<u64> {
        let count: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM ip_range WHERE forward_dns_server_id = ? OR reverse_dns_server_id = ?",
        )
        .bind(dns_server_id)
        .bind(dns_server_id)
        .fetch_one(&self.db)
        .await?;

        Ok(count.0 as u64)
    }

    async fn update_ip_range_dns(&self, range: &IpRange) -> DbResult<()> {
        sqlx::query(
            "UPDATE ip_range SET forward_dns_server_id = ?, reverse_dns_server_id = ?, forward_zone_id = ?, reverse_zone_id = ? WHERE id = ?",
        )
        .bind(range.forward_dns_server_id)
        .bind(range.reverse_dns_server_id)
        .bind(&range.forward_zone_id)
        .bind(&range.reverse_zone_id)
        .bind(range.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn list_router_tunnels(&self, router_id: u64) -> DbResult<Vec<RouterTunnel>> {
        Ok(
            sqlx::query_as("select * from router_tunnel where router_id=?")
                .bind(router_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn upsert_router_tunnel(&self, tunnel: &RouterTunnel) -> DbResult<u64> {
        Ok(sqlx::query(
            r#"insert into router_tunnel (router_id, name, kind, local_addr, remote_addr, enabled, last_seen)
               values (?, ?, ?, ?, ?, ?, current_timestamp)
               on duplicate key update
                 kind = values(kind),
                 local_addr = values(local_addr),
                 remote_addr = values(remote_addr),
                 enabled = values(enabled),
                 last_seen = current_timestamp"#,
        )
        .bind(tunnel.router_id)
        .bind(&tunnel.name)
        .bind(tunnel.kind)
        .bind(&tunnel.local_addr)
        .bind(&tunnel.remote_addr)
        .bind(tunnel.enabled)
        .execute(&self.db)
        .await?
        .last_insert_id())
    }

    async fn delete_router_tunnel(&self, id: u64) -> DbResult<()> {
        sqlx::query("delete from router_tunnel where id=?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn insert_router_tunnel_traffic(&self, sample: &RouterTunnelTraffic) -> DbResult<u64> {
        Ok(sqlx::query(
            r#"insert into router_tunnel_traffic (router_id, tunnel_name, rx_bytes, tx_bytes, sampled_at)
               values (?, ?, ?, ?, current_timestamp)"#,
        )
        .bind(sample.router_id)
        .bind(&sample.tunnel_name)
        .bind(sample.rx_bytes)
        .bind(sample.tx_bytes)
        .execute(&self.db)
        .await?
        .last_insert_id())
    }

    async fn list_router_tunnel_traffic(
        &self,
        router_id: u64,
        tunnel_name: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> DbResult<Vec<RouterTunnelTraffic>> {
        Ok(sqlx::query_as(
            r#"select * from router_tunnel_traffic
               where router_id=? and tunnel_name=? and sampled_at >= ? and sampled_at <= ?
               order by sampled_at asc"#,
        )
        .bind(router_id)
        .bind(tunnel_name)
        .bind(from)
        .bind(to)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_router_bgp_sessions(&self, router_id: u64) -> DbResult<Vec<RouterBgpSession>> {
        Ok(
            sqlx::query_as("select * from router_bgp_session where router_id=?")
                .bind(router_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn upsert_router_bgp_session(&self, session: &RouterBgpSession) -> DbResult<u64> {
        Ok(sqlx::query(
            r#"insert into router_bgp_session
                 (router_id, name, peer_ip, peer_asn, local_asn, state, prefixes_received, prefixes_sent, enabled, direction, last_seen)
               values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, current_timestamp)
               on duplicate key update
                 peer_ip = values(peer_ip),
                 peer_asn = values(peer_asn),
                 local_asn = values(local_asn),
                 state = values(state),
                 prefixes_received = values(prefixes_received),
                 prefixes_sent = values(prefixes_sent),
                 -- `enabled` is only set on first import (from the BGP state); once
                 -- the row exists it is administratively controlled via toggle and
                 -- must NOT be overwritten by discovery refreshes.
                 direction = values(direction),
                 last_seen = current_timestamp"#,
        )
        .bind(session.router_id)
        .bind(&session.name)
        .bind(&session.peer_ip)
        .bind(session.peer_asn)
        .bind(session.local_asn)
        .bind(&session.state)
        .bind(session.prefixes_received)
        .bind(session.prefixes_sent)
        .bind(session.enabled)
        .bind(session.direction)
        .execute(&self.db)
        .await?
        .last_insert_id())
    }

    async fn set_router_bgp_session_enabled(
        &self,
        router_id: u64,
        name: &str,
        enabled: bool,
    ) -> DbResult<()> {
        sqlx::query("update router_bgp_session set enabled=? where router_id=? and name=?")
            .bind(enabled)
            .bind(router_id)
            .bind(name)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn delete_router_bgp_session(&self, id: u64) -> DbResult<()> {
        sqlx::query("delete from router_bgp_session where id=?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn list_router_bgp_routes(&self, router_id: u64) -> DbResult<Vec<RouterBgpRoute>> {
        Ok(
            sqlx::query_as("select * from router_bgp_route where router_id=?")
                .bind(router_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn replace_router_bgp_routes(
        &self,
        router_id: u64,
        routes: &[RouterBgpRoute],
    ) -> DbResult<()> {
        let mut tx = self.db.begin().await?;
        sqlx::query("delete from router_bgp_route where router_id=?")
            .bind(router_id)
            .execute(&mut *tx)
            .await?;
        for route in routes {
            sqlx::query(
                r#"insert into router_bgp_route
                     (router_id, prefix, next_hop, is_default, last_seen)
                   values (?, ?, ?, ?, current_timestamp)"#,
            )
            .bind(router_id)
            .bind(&route.prefix)
            .bind(&route.next_hop)
            .bind(route.is_default)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn get_vm_ip_assignment(&self, id: u64) -> DbResult<VmIpAssignment> {
        Ok(sqlx::query_as("select * from vm_ip_assignment where id=?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_vm_ip_assignment_by_ip(&self, ip: &str) -> DbResult<VmIpAssignment> {
        Ok(
            sqlx::query_as("select * from vm_ip_assignment where ip=? and deleted=0")
                .bind(ip)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn get_access_policy(&self, access_policy_id: u64) -> DbResult<AccessPolicy> {
        Ok(sqlx::query_as("select * from access_policy where id=?")
            .bind(access_policy_id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_company(&self, company_id: u64) -> DbResult<Company> {
        Ok(sqlx::query_as("select * from company where id=?")
            .bind(company_id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_companies(&self) -> DbResult<Vec<Company>> {
        Ok(sqlx::query_as("select * from company order by id")
            .fetch_all(&self.db)
            .await?)
    }

    async fn get_vm_base_currency(&self, vm_id: u64) -> DbResult<String> {
        let currency = sqlx::query_scalar::<_, String>(
            "SELECT COALESCE(c.base_currency, 'EUR') as base_currency 
             FROM vm v
             JOIN vm_host vh ON v.host_id = vh.id  
             JOIN region vhr ON vh.region_id = vhr.id
             LEFT JOIN company c ON vhr.company_id = c.id
             WHERE v.id = ?",
        )
        .bind(vm_id)
        .fetch_one(&self.db)
        .await?;
        Ok(currency)
    }

    async fn get_vm_company_id(&self, vm_id: u64) -> DbResult<u64> {
        let company_id = sqlx::query_scalar::<_, u64>(
            "SELECT vhr.company_id 
             FROM vm v
             JOIN vm_host vh ON v.host_id = vh.id  
             JOIN region vhr ON vh.region_id = vhr.id
             WHERE v.id = ?",
        )
        .bind(vm_id)
        .fetch_one(&self.db)
        .await?;
        Ok(company_id)
    }

    async fn insert_vm_history(&self, history: &VmHistory) -> DbResult<u64> {
        Ok(sqlx::query("insert into vm_history(vm_id,action_type,initiated_by_user,previous_state,new_state,metadata,description) values(?,?,?,?,?,?,?) returning id")
            .bind(history.vm_id)
            .bind(&history.action_type)
            .bind(history.initiated_by_user)
            .bind(&history.previous_state)
            .bind(&history.new_state)
            .bind(&history.metadata)
            .bind(&history.description)
            .fetch_one(&self.db)
            .await?
            .try_get(0)?)
    }

    async fn list_vm_history(&self, vm_id: u64) -> DbResult<Vec<VmHistory>> {
        Ok(
            sqlx::query_as("select * from vm_history where vm_id = ? order by timestamp desc")
                .bind(vm_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_vm_history_paginated(
        &self,
        vm_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<Vec<VmHistory>> {
        Ok(sqlx::query_as(
            "select * from vm_history where vm_id = ? order by timestamp desc limit ? offset ?",
        )
        .bind(vm_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?)
    }

    async fn get_vm_history(&self, id: u64) -> DbResult<VmHistory> {
        Ok(sqlx::query_as("select * from vm_history where id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    // ── Support agent conversations ──────────────────────────────

    async fn upsert_agent_conversation(
        &self,
        conversation_key: &str,
        user_id: Option<u64>,
    ) -> DbResult<AgentConversation> {
        // `insert ignore` + fallback select is the same idiom as upsert_user:
        // the unique key on conversation_key makes the insert a no-op when the
        // thread already exists.
        sqlx::query("insert ignore into agent_conversation(conversation_key,user_id) values(?,?)")
            .bind(conversation_key)
            .bind(user_id)
            .execute(&self.db)
            .await?;

        // Link a thread that started anonymous once the sender resolves to an
        // account. Never clear an existing link on an unresolved lookup.
        if user_id.is_some() {
            sqlx::query(
                "update agent_conversation set user_id=? where conversation_key=? and user_id is null",
            )
            .bind(user_id)
            .bind(conversation_key)
            .execute(&self.db)
            .await?;
        }

        Ok(
            sqlx::query_as("select * from agent_conversation where conversation_key=?")
                .bind(conversation_key)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn get_agent_conversation(&self, id: u64) -> DbResult<AgentConversation> {
        Ok(
            sqlx::query_as("select * from agent_conversation where id=?")
                .bind(id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn get_agent_conversation_overview(
        &self,
        id: u64,
    ) -> DbResult<AgentConversationOverview> {
        Ok(sqlx::query_as::<_, AgentConversationOverview>(&format!(
            "{AGENT_CONVERSATION_OVERVIEW_SELECT} where c.id = ?"
        ))
        .bind(id)
        .fetch_one(&self.db)
        .await?)
    }

    async fn list_agent_conversations(
        &self,
        filter: &AgentConversationFilter,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AgentConversationOverview>, u64)> {
        let mut query = FilteredQuery::over(
            AGENT_CONVERSATION_OVERVIEW_SELECT,
            "SELECT COUNT(*) FROM agent_conversation c",
        );
        if let Some(user_id) = filter.user_id {
            query.eq("c.user_id", user_id);
        }
        if let Some(term) = filter
            .key_search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            query.search(&["c.conversation_key"], term);
        }

        // Ordered by `updated` (touched on every append and every compaction),
        // with id as the tie-break so a page boundary is stable when several
        // threads share a timestamp.
        query
            .fetch(&self.db, "c.updated DESC, c.id DESC", limit, offset)
            .await
    }

    async fn count_agent_messages(&self, conversation_id: u64) -> DbResult<u64> {
        let count: i64 = sqlx::query("select count(*) from agent_message where conversation_id=?")
            .bind(conversation_id)
            .fetch_one(&self.db)
            .await?
            .try_get(0)?;
        Ok(count.max(0) as u64)
    }

    async fn max_agent_message_id(&self, conversation_id: u64) -> DbResult<u64> {
        // `coalesce` so a conversation with no messages answers 0 rather than
        // failing to decode a NULL max(), and `cast` so the result is
        // BIGINT UNSIGNED: an aggregate over an unsigned column still comes back
        // signed once coalesced with a literal, which will not decode into u64.
        let max: u64 =
            sqlx::query(
                "select cast(coalesce(max(id), 0) as unsigned) from agent_message where conversation_id=?",
            )
                .bind(conversation_id)
                .fetch_one(&self.db)
                .await?
                .try_get(0)?;
        Ok(max)
    }

    async fn set_agent_conversation_memory(
        &self,
        conversation_id: u64,
        summary: Option<&str>,
        compacted_upto: u64,
    ) -> DbResult<()> {
        // No `greatest` here, unlike compact_agent_conversation: an admin reset
        // must be able to move the watermark backwards.
        sqlx::query(
            r#"update agent_conversation
                  set summary=?, compacted_upto=?
                where id=?"#,
        )
        .bind(summary)
        .bind(compacted_upto)
        .bind(conversation_id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn append_agent_messages(
        &self,
        conversation_id: u64,
        messages: &[NewAgentMessage],
    ) -> DbResult<Vec<u64>> {
        if messages.is_empty() {
            return Ok(vec![]);
        }

        // One transaction so a turn lands whole: a persisted assistant tool-call
        // row without its matching tool-result rows would replay as a malformed
        // message list on the next turn.
        let mut tx = self.db.begin().await?;
        let mut ids = Vec::with_capacity(messages.len());
        for message in messages {
            let id: u64 = sqlx::query(
                r#"insert into agent_message
                     (conversation_id, role, channel, content, tool_calls, tool_call_id)
                   values (?, ?, ?, ?, ?, ?) returning id"#,
            )
            .bind(conversation_id)
            .bind(message.role)
            .bind(message.channel)
            .bind(message.content.clone().map(EncryptedString::new))
            .bind(&message.tool_calls)
            .bind(&message.tool_call_id)
            .fetch_one(&mut *tx)
            .await?
            .try_get(0)?;
            ids.push(id);
        }

        // Touch the parent so `updated` tracks activity, not just compaction.
        sqlx::query("update agent_conversation set updated=current_timestamp where id=?")
            .bind(conversation_id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(ids)
    }

    async fn list_agent_messages_after_watermark(
        &self,
        conversation_id: u64,
    ) -> DbResult<Vec<AgentMessage>> {
        Ok(sqlx::query_as(
            r#"select m.* from agent_message m
                 join agent_conversation c on c.id = m.conversation_id
                where m.conversation_id = ? and m.id > c.compacted_upto
                order by m.id asc"#,
        )
        .bind(conversation_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_agent_messages_paginated(
        &self,
        conversation_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<Vec<AgentMessage>> {
        Ok(sqlx::query_as(
            "select * from agent_message where conversation_id=? order by id asc limit ? offset ?",
        )
        .bind(conversation_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?)
    }

    async fn compact_agent_conversation(
        &self,
        conversation_id: u64,
        summary: &str,
        compacted_upto: u64,
    ) -> DbResult<()> {
        // `greatest` keeps the watermark monotonic: a compaction racing with a
        // later one must never re-expose messages already folded into a summary.
        sqlx::query(
            r#"update agent_conversation
                  set summary=?, compacted_upto=greatest(compacted_upto, ?)
                where id=?"#,
        )
        .bind(summary)
        .bind(compacted_upto)
        .bind(conversation_id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn record_agent_escalation(
        &self,
        conversation_id: u64,
        reason: &str,
        vm_ids: &str,
    ) -> DbResult<()> {
        sqlx::query(
            r#"update agent_conversation
                  set escalated_at=current_timestamp,
                      escalation_count=escalation_count+1,
                      escalation_reason=?,
                      escalation_vm_ids=?
                where id=?"#,
        )
        .bind(reason)
        .bind(vm_ids)
        .bind(conversation_id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn execute_query(&self, query: &str) -> DbResult<u64> {
        let result = sqlx::query(query).execute(&self.db).await?;
        Ok(result.rows_affected())
    }

    async fn execute_query_with_string_params(
        &self,
        query: &str,
        params: Vec<String>,
    ) -> DbResult<u64> {
        let mut query_builder = sqlx::query(query);
        for param in params {
            query_builder = query_builder.bind(param);
        }
        let result = query_builder.execute(&self.db).await?;
        Ok(result.rows_affected())
    }

    async fn fetch_raw_strings(&self, query: &str) -> DbResult<Vec<(u64, String)>> {
        let rows = sqlx::query(query).fetch_all(&self.db).await?;

        let mut results = Vec::new();
        for row in rows {
            let id: u64 = row.try_get(0)?;
            let value: String = row.try_get(1)?;
            results.push((id, value));
        }
        Ok(results)
    }

    async fn get_bulk_message_recipients(&self, target: &BulkMessageTarget) -> DbResult<Vec<User>> {
        // A target that carries only empty lists resolves to nobody. Return an
        // empty set rather than falling through to "everyone".
        if target.is_explicitly_empty() {
            return Ok(vec![]);
        }

        let mut query = sqlx::QueryBuilder::new("SELECT * FROM users WHERE id IN (");
        if target.is_empty() {
            // No targeting: every user with at least one live VM.
            query.push("SELECT DISTINCT user_id FROM vm WHERE deleted = 0");
        } else {
            let mut first = true;
            let mut push_clause =
                |query: &mut sqlx::QueryBuilder<sqlx::MySql>, prefix: &str, ids: &Vec<u64>| {
                    if ids.is_empty() {
                        return;
                    }
                    if !first {
                        query.push(" UNION ");
                    }
                    first = false;
                    query.push(prefix);
                    let mut sep = query.separated(", ");
                    for id in ids {
                        sep.push_bind(*id);
                    }
                    query.push(")");
                };

            if let Some(ids) = &target.user_ids {
                push_clause(&mut query, "SELECT id FROM users WHERE id IN (", ids);
            }
            if let Some(ids) = &target.vm_ids {
                push_clause(
                    &mut query,
                    "SELECT user_id FROM vm WHERE deleted = 0 AND id IN (",
                    ids,
                );
            }
            if let Some(ids) = &target.host_ids {
                push_clause(
                    &mut query,
                    "SELECT user_id FROM vm WHERE deleted = 0 AND host_id IN (",
                    ids,
                );
            }
            if let Some(ids) = &target.region_ids {
                push_clause(
                    &mut query,
                    "SELECT v.user_id FROM vm v JOIN vm_host h ON v.host_id = h.id \
                     WHERE v.deleted = 0 AND h.region_id IN (",
                    ids,
                );
            }
        }
        query.push(") ORDER BY id");

        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn list_admin_user_ids(&self) -> DbResult<Vec<u64>> {
        let query = r#"
            SELECT DISTINCT user_id
            FROM admin_role_assignments
            WHERE expires_at IS NULL OR expires_at > NOW()
            ORDER BY user_id
        "#;

        let user_ids = sqlx::query_scalar::<_, u64>(query)
            .fetch_all(&self.db)
            .await?;

        Ok(user_ids)
    }

    // ========================================================================
    // Subscription Billing System Implementations
    // ========================================================================

    // Subscriptions
    async fn list_subscriptions(&self) -> DbResult<Vec<Subscription>> {
        Ok(
            sqlx::query_as("SELECT * FROM subscription ORDER BY id DESC")
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_subscriptions_by_user(&self, user_id: u64) -> DbResult<Vec<Subscription>> {
        Ok(
            sqlx::query_as("SELECT * FROM subscription WHERE user_id = ? ORDER BY id DESC")
                .bind(user_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_subscriptions_paginated(
        &self,
        user_id: Option<u64>,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<Subscription>, u64)> {
        let (total, rows) = if let Some(uid) = user_id {
            let total: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM subscription WHERE user_id = ?")
                    .bind(uid)
                    .fetch_one(&self.db)
                    .await?;
            let rows = sqlx::query_as(
                "SELECT * FROM subscription WHERE user_id = ? ORDER BY id DESC LIMIT ? OFFSET ?",
            )
            .bind(uid)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db)
            .await?;
            (total, rows)
        } else {
            let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM subscription")
                .fetch_one(&self.db)
                .await?;
            let rows =
                sqlx::query_as("SELECT * FROM subscription ORDER BY id DESC LIMIT ? OFFSET ?")
                    .bind(limit)
                    .bind(offset)
                    .fetch_all(&self.db)
                    .await?;
            (total, rows)
        };
        Ok((rows, total as u64))
    }

    async fn admin_list_subscriptions_filtered(
        &self,
        limit: u64,
        offset: u64,
        user_id: Option<u64>,
        search: Option<&str>,
        is_active: Option<bool>,
        auto_renewal: Option<bool>,
    ) -> DbResult<(Vec<Subscription>, u64)> {
        let base_from = "subscription";

        let mut count_query = sqlx::QueryBuilder::new("SELECT COUNT(*) FROM ");
        count_query.push(base_from);

        let mut data_query = sqlx::QueryBuilder::new("SELECT * FROM ");
        data_query.push(base_from);

        let mut has_conditions = false;

        if let Some(uid) = user_id {
            if !has_conditions {
                count_query.push(" WHERE ");
                data_query.push(" WHERE ");
                has_conditions = true;
            } else {
                count_query.push(" AND ");
                data_query.push(" AND ");
            }
            count_query.push("user_id = ").push_bind(uid);
            data_query.push("user_id = ").push_bind(uid);
        }

        if let Some(search) = search.map(str::trim).filter(|s| !s.is_empty()) {
            // Escape LIKE wildcards so the term is matched literally, then wrap in %...%
            let escaped = search
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            let pattern = format!("%{}%", escaped.to_lowercase());

            if !has_conditions {
                count_query.push(" WHERE ");
                data_query.push(" WHERE ");
                has_conditions = true;
            } else {
                count_query.push(" AND ");
                data_query.push(" AND ");
            }
            count_query
                .push("(LOWER(name) LIKE ")
                .push_bind(pattern.clone())
                .push(" OR LOWER(COALESCE(description, '')) LIKE ")
                .push_bind(pattern.clone())
                .push(")");
            data_query
                .push("(LOWER(name) LIKE ")
                .push_bind(pattern.clone())
                .push(" OR LOWER(COALESCE(description, '')) LIKE ")
                .push_bind(pattern)
                .push(")");
        }

        if let Some(active) = is_active {
            if !has_conditions {
                count_query.push(" WHERE ");
                data_query.push(" WHERE ");
                has_conditions = true;
            } else {
                count_query.push(" AND ");
                data_query.push(" AND ");
            }
            count_query.push("is_active = ").push_bind(active);
            data_query.push("is_active = ").push_bind(active);
        }

        if let Some(auto_renewal) = auto_renewal {
            if !has_conditions {
                count_query.push(" WHERE ");
                data_query.push(" WHERE ");
            } else {
                count_query.push(" AND ");
                data_query.push(" AND ");
            }
            count_query
                .push("auto_renewal_enabled = ")
                .push_bind(auto_renewal);
            data_query
                .push("auto_renewal_enabled = ")
                .push_bind(auto_renewal);
        }

        let total: i64 = count_query.build_query_scalar().fetch_one(&self.db).await?;

        data_query
            .push(" ORDER BY id DESC LIMIT ")
            .push_bind(limit)
            .push(" OFFSET ")
            .push_bind(offset);

        let rows: Vec<Subscription> = data_query.build_query_as().fetch_all(&self.db).await?;

        Ok((rows, total as u64))
    }

    async fn list_subscriptions_active(&self, user_id: u64) -> DbResult<Vec<Subscription>> {
        Ok(
            sqlx::query_as("SELECT * FROM subscription WHERE user_id = ? AND is_active = 1")
                .bind(user_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_expiring_subscriptions(
        &self,
        within_seconds: u64,
    ) -> DbResult<Vec<Subscription>> {
        Ok(sqlx::query_as(
            "SELECT * FROM subscription WHERE is_active = 1 AND expires IS NOT NULL \
             AND expires < DATE_ADD(NOW(), INTERVAL ? SECOND) AND expires > NOW()",
        )
        .bind(within_seconds)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_expired_subscriptions(&self) -> DbResult<Vec<Subscription>> {
        Ok(sqlx::query_as(
            "SELECT * FROM subscription WHERE is_active = 1 AND expires IS NOT NULL \
             AND expires < NOW()",
        )
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_lifecycle_subscriptions(&self) -> DbResult<Vec<Subscription>> {
        Ok(
            sqlx::query_as(
                "SELECT * FROM subscription WHERE is_active = 1 AND expires IS NOT NULL",
            )
            .fetch_all(&self.db)
            .await?,
        )
    }

    async fn list_never_paid_subscriptions(
        &self,
        older_than_seconds: u64,
    ) -> DbResult<Vec<Subscription>> {
        Ok(sqlx::query_as(
            "SELECT * FROM subscription WHERE is_setup = 0 \
             AND created < DATE_SUB(NOW(), INTERVAL ? SECOND)",
        )
        .bind(older_than_seconds)
        .fetch_all(&self.db)
        .await?)
    }

    async fn deactivate_subscription(&self, id: u64) -> DbResult<()> {
        let mut tx = self.db.begin().await?;
        sqlx::query("UPDATE subscription SET is_active = 0 WHERE id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE ip_range_subscription ips \
             INNER JOIN subscription_line_item sli ON ips.subscription_line_item_id = sli.id \
             SET ips.is_active = 0, ips.ended_at = NOW() \
             WHERE sli.subscription_id = ? AND ips.ended_at IS NULL",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn get_subscription(&self, id: u64) -> DbResult<Subscription> {
        Ok(sqlx::query_as("SELECT * FROM subscription WHERE id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_subscription_by_ext_id(&self, external_id: &str) -> DbResult<Subscription> {
        Ok(
            sqlx::query_as("SELECT * FROM subscription WHERE external_id = ?")
                .bind(external_id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn insert_subscription(&self, subscription: &Subscription) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO subscription (user_id, company_id, name, description, created, expires, is_active, is_setup, currency, interval_amount, interval_type, setup_fee, auto_renewal_enabled, external_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(subscription.user_id)
        .bind(subscription.company_id)
        .bind(&subscription.name)
        .bind(&subscription.description)
        .bind(subscription.created)
        .bind(subscription.expires)
        .bind(subscription.is_active)
        .bind(subscription.is_setup)
        .bind(&subscription.currency)
        .bind(subscription.interval_amount)
        .bind(subscription.interval_type)
        .bind(subscription.setup_fee)
        .bind(subscription.auto_renewal_enabled)
        .bind(&subscription.external_id)
        .execute(&self.db)
        .await?;

        Ok(res.last_insert_id())
    }

    async fn insert_subscription_with_line_items(
        &self,
        subscription: &Subscription,
        mut line_items: Vec<SubscriptionLineItem>,
    ) -> DbResult<(u64, Vec<u64>)> {
        let mut tx = self.db.begin().await?;

        // Insert subscription
        let res = sqlx::query(
            "INSERT INTO subscription (user_id, company_id, name, description, created, expires, is_active, is_setup, currency, interval_amount, interval_type, setup_fee, auto_renewal_enabled, external_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(subscription.user_id)
        .bind(subscription.company_id)
        .bind(&subscription.name)
        .bind(&subscription.description)
        .bind(subscription.created)
        .bind(subscription.expires)
        .bind(subscription.is_active)
        .bind(subscription.is_setup)
        .bind(&subscription.currency)
        .bind(subscription.interval_amount)
        .bind(subscription.interval_type)
        .bind(subscription.setup_fee)
        .bind(subscription.auto_renewal_enabled)
        .bind(&subscription.external_id)
        .execute(&mut *tx)
        .await?;

        let subscription_id = res.last_insert_id();
        let mut line_item_ids = Vec::with_capacity(line_items.len());

        // Insert all line items with the subscription_id
        for line_item in &mut line_items {
            line_item.subscription_id = subscription_id;

            let li_res = sqlx::query(
                "INSERT INTO subscription_line_item (subscription_id, subscription_type, name, description, amount, setup_amount, configuration, parent_line_item_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            )
            .bind(line_item.subscription_id)
            .bind(line_item.subscription_type)
            .bind(&line_item.name)
            .bind(&line_item.description)
            .bind(line_item.amount)
            .bind(line_item.setup_amount)
            .bind(&line_item.configuration)
            .bind(line_item.parent_line_item_id)
            .execute(&mut *tx)
            .await?;

            line_item_ids.push(li_res.last_insert_id());
        }

        tx.commit().await?;
        Ok((subscription_id, line_item_ids))
    }

    async fn update_subscription(&self, subscription: &Subscription) -> DbResult<()> {
        sqlx::query(
            "UPDATE subscription SET user_id = ?, company_id = ?, name = ?, description = ?, expires = ?, is_active = ?, is_setup = ?, currency = ?, interval_amount = ?, interval_type = ?, setup_fee = ?, auto_renewal_enabled = ?, external_id = ? WHERE id = ?"
        )
        .bind(subscription.user_id)
        .bind(subscription.company_id)
        .bind(&subscription.name)
        .bind(&subscription.description)
        .bind(subscription.expires)
        .bind(subscription.is_active)
        .bind(subscription.is_setup)
        .bind(&subscription.currency)
        .bind(subscription.interval_amount)
        .bind(subscription.interval_type)
        .bind(subscription.setup_fee)
        .bind(subscription.auto_renewal_enabled)
        .bind(&subscription.external_id)
        .bind(subscription.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn delete_subscription(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM subscription WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn hard_delete_subscription(&self, id: u64) -> DbResult<()> {
        // Guard: a VM or app deployment still pointing at one of the line items
        // would be orphaned (and the FK would reject the delete anyway), so
        // refuse with a message that says which resource is in the way.
        for (table, label) in [("vm", "VM"), ("app_deployment", "app deployment")] {
            let referencing: i64 = sqlx::query_scalar(&format!(
                "select count(*) from {table} r \
                 join subscription_line_item li on li.id = r.subscription_line_item_id \
                 where li.subscription_id = ?"
            ))
            .bind(id)
            .fetch_one(&self.db)
            .await?;
            if referencing > 0 {
                return Err(DbError::Source(
                    anyhow!(
                        "Cannot purge subscription with {referencing} attached {label}(s); delete them first"
                    )
                    .into_boxed_dyn_error(),
                ));
            }
        }

        let mut tx = self.db.begin().await?;

        // subscription_payment has no ON DELETE CASCADE so it must be cleared
        // first; subscription_line_item does cascade from subscription.
        record_onchain_address_owners(&mut tx, id, None).await?;
        sqlx::query("delete from subscription_payment where subscription_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("delete from subscription where id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(())
    }

    async fn get_subscription_base_currency(&self, subscription_id: u64) -> DbResult<String> {
        let result: (String,) = sqlx::query_as(
            "SELECT c.base_currency 
             FROM subscription s
             JOIN company c ON s.company_id = c.id
             WHERE s.id = ?",
        )
        .bind(subscription_id)
        .fetch_one(&self.db)
        .await?;

        Ok(result.0)
    }

    // Subscription Line Items
    async fn list_subscription_line_items(
        &self,
        subscription_id: u64,
    ) -> DbResult<Vec<SubscriptionLineItem>> {
        Ok(
            sqlx::query_as("SELECT * FROM subscription_line_item WHERE subscription_id = ?")
                .bind(subscription_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn get_subscription_line_item(&self, id: u64) -> DbResult<SubscriptionLineItem> {
        Ok(
            sqlx::query_as("SELECT * FROM subscription_line_item WHERE id = ?")
                .bind(id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn get_subscription_by_line_item_id(&self, line_item_id: u64) -> DbResult<Subscription> {
        Ok(sqlx::query_as(
            "SELECT s.* FROM subscription s
             INNER JOIN subscription_line_item sli ON sli.subscription_id = s.id
             WHERE sli.id = ?",
        )
        .bind(line_item_id)
        .fetch_one(&self.db)
        .await?)
    }

    async fn list_subscriptions_by_ids(&self, ids: &[u64]) -> DbResult<Vec<Subscription>> {
        if ids.is_empty() {
            return Ok(vec![]);
        }
        let mut query = sqlx::QueryBuilder::new("SELECT * FROM subscription WHERE id IN (");
        let mut separated = query.separated(", ");
        for id in ids {
            separated.push_bind(id);
        }
        query.push(")");
        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn list_subscription_line_items_by_ids(
        &self,
        ids: &[u64],
    ) -> DbResult<Vec<SubscriptionLineItem>> {
        if ids.is_empty() {
            return Ok(vec![]);
        }
        let mut query =
            sqlx::QueryBuilder::new("SELECT * FROM subscription_line_item WHERE id IN (");
        let mut separated = query.separated(", ");
        for id in ids {
            separated.push_bind(id);
        }
        query.push(")");
        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn list_subscription_line_items_by_subscriptions(
        &self,
        subscription_ids: &[u64],
    ) -> DbResult<Vec<SubscriptionLineItem>> {
        if subscription_ids.is_empty() {
            return Ok(vec![]);
        }
        let mut query = sqlx::QueryBuilder::new(
            "SELECT * FROM subscription_line_item WHERE subscription_id IN (",
        );
        let mut separated = query.separated(", ");
        for id in subscription_ids {
            separated.push_bind(id);
        }
        query.push(")");
        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn count_subscription_payments_by_subscriptions(
        &self,
        subscription_ids: &[u64],
    ) -> DbResult<Vec<(u64, u64)>> {
        if subscription_ids.is_empty() {
            return Ok(vec![]);
        }
        let mut query = sqlx::QueryBuilder::new(
            "SELECT subscription_id, cast(count(*) as unsigned) \
             FROM subscription_payment WHERE subscription_id IN (",
        );
        let mut separated = query.separated(", ");
        for id in subscription_ids {
            separated.push_bind(id);
        }
        query.push(") GROUP BY subscription_id");
        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn insert_subscription_line_item(
        &self,
        line_item: &SubscriptionLineItem,
    ) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO subscription_line_item (subscription_id, subscription_type, name, description, amount, setup_amount, configuration, parent_line_item_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(line_item.subscription_id)
        .bind(line_item.subscription_type)
        .bind(&line_item.name)
        .bind(&line_item.description)
        .bind(line_item.amount)
        .bind(line_item.setup_amount)
        .bind(&line_item.configuration)
        .bind(line_item.parent_line_item_id)
        .execute(&self.db)
        .await?;

        Ok(res.last_insert_id())
    }

    async fn update_subscription_line_item(
        &self,
        line_item: &SubscriptionLineItem,
    ) -> DbResult<()> {
        sqlx::query(
            "UPDATE subscription_line_item SET subscription_id = ?, subscription_type = ?, name = ?, description = ?, amount = ?, setup_amount = ?, configuration = ?, deactivated_at = ?, parent_line_item_id = ? WHERE id = ?"
        )
        .bind(line_item.subscription_id)
        .bind(line_item.subscription_type)
        .bind(&line_item.name)
        .bind(&line_item.description)
        .bind(line_item.amount)
        .bind(line_item.setup_amount)
        .bind(&line_item.configuration)
        .bind(line_item.deactivated_at)
        .bind(line_item.parent_line_item_id)
        .bind(line_item.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn delete_subscription_line_item(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM subscription_line_item WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    // Subscription Payments
    async fn list_subscription_payments(
        &self,
        subscription_id: u64,
    ) -> DbResult<Vec<SubscriptionPayment>> {
        Ok(sqlx::query_as(
            "SELECT * FROM subscription_payment WHERE subscription_id = ? ORDER BY created DESC",
        )
        .bind(subscription_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_subscription_payments_paginated(
        &self,
        subscription_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<SubscriptionPayment>, u64)> {
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM subscription_payment WHERE subscription_id = ?",
        )
        .bind(subscription_id)
        .fetch_one(&self.db)
        .await?;
        let rows = sqlx::query_as(
            "SELECT * FROM subscription_payment WHERE subscription_id = ? ORDER BY created DESC LIMIT ? OFFSET ?",
        )
        .bind(subscription_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        Ok((rows, total as u64))
    }

    async fn list_subscription_payments_by_user(
        &self,
        user_id: u64,
    ) -> DbResult<Vec<SubscriptionPayment>> {
        Ok(sqlx::query_as(
            "SELECT * FROM subscription_payment WHERE user_id = ? ORDER BY created DESC",
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn get_subscription_payment(&self, id: &Vec<u8>) -> DbResult<SubscriptionPayment> {
        Ok(
            sqlx::query_as("SELECT * FROM subscription_payment WHERE id = ?")
                .bind(id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn list_refunds_for_payment(
        &self,
        payment_id: &Vec<u8>,
    ) -> DbResult<Vec<SubscriptionPayment>> {
        Ok(sqlx::query_as(
            "SELECT * FROM subscription_payment WHERE refunded_payment_id = ? ORDER BY created",
        )
        .bind(payment_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn get_subscription_payment_by_ext_id(
        &self,
        external_id: &str,
    ) -> DbResult<SubscriptionPayment> {
        Ok(
            sqlx::query_as("SELECT * FROM subscription_payment WHERE external_id = ?")
                .bind(external_id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn list_subscription_payments_by_method(
        &self,
        method: PaymentMethod,
    ) -> DbResult<Vec<SubscriptionPayment>> {
        Ok(
            sqlx::query_as("SELECT * FROM subscription_payment WHERE payment_method = ?")
                .bind(method as u16)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_expired_unpaid_gateway_payments(
        &self,
        now: DateTime<Utc>,
    ) -> DbResult<Vec<SubscriptionPayment>> {
        Ok(sqlx::query_as(
            "SELECT * FROM subscription_payment WHERE is_paid = 0 AND expires < ? AND external_id LIKE 'pgw:%' AND payment_type != ? AND status NOT IN (?, ?) ORDER BY expires LIMIT 500",
        )
        .bind(now)
        .bind(crate::SubscriptionPaymentType::Refund)
        .bind(crate::PaymentStatus::Collecting)
        .bind(crate::PaymentStatus::Credited)
        .fetch_all(&self.db)
        .await?)
    }

    async fn gateway_payment_stats(
        &self,
        company_id: u64,
        since: DateTime<Utc>,
    ) -> DbResult<(u64, Option<DateTime<Utc>>)> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM subscription_payment sp JOIN subscription s ON s.id = sp.subscription_id WHERE s.company_id = ? AND sp.external_id LIKE 'pgw:%' AND sp.created >= ?",
        )
        .bind(company_id)
        .bind(since)
        .fetch_one(&self.db)
        .await?;
        let last: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT MAX(sp.paid_at) FROM subscription_payment sp JOIN subscription s ON s.id = sp.subscription_id WHERE s.company_id = ? AND sp.external_id LIKE 'pgw:%' AND sp.is_paid = 1",
        )
        .bind(company_id)
        .fetch_one(&self.db)
        .await?;
        Ok((count as u64, last))
    }

    async fn get_subscription_payment_with_company(
        &self,
        id: &Vec<u8>,
    ) -> DbResult<SubscriptionPaymentWithCompany> {
        Ok(sqlx::query_as(
            "SELECT sp.*,
             c.id as company_id, c.name as company_name, c.base_currency as company_base_currency,
             v.id as vm_id,
             vh.id as host_id, vh.name as host_name,
             vhr.id as region_id, vhr.name as region_name
             FROM subscription_payment sp
             JOIN subscription s ON sp.subscription_id = s.id
             LEFT JOIN subscription_line_item sli ON sli.subscription_id = s.id
                 AND sli.subscription_type = 3
             LEFT JOIN vm v ON v.subscription_line_item_id = sli.id
             LEFT JOIN vm_host vh ON v.host_id = vh.id
             LEFT JOIN region vhr ON vh.region_id = vhr.id
             JOIN company c ON (CASE WHEN vhr.company_id IS NOT NULL
                                     THEN vhr.company_id
                                     ELSE s.company_id END) = c.id
             WHERE sp.id = ?",
        )
        .bind(id)
        .fetch_one(&self.db)
        .await?)
    }

    async fn insert_subscription_payment(&self, payment: &SubscriptionPayment) -> DbResult<()> {
        insert_subscription_payment_with(&self.db, payment).await?;
        Ok(())
    }

    async fn delete_collecting_subscription_payment(&self, id: &Vec<u8>) -> DbResult<()> {
        sqlx::query("DELETE FROM subscription_payment WHERE id = ? AND is_paid = 0 AND status = ?")
            .bind(id)
            .bind(crate::PaymentStatus::Collecting)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn update_subscription_payment(&self, payment: &SubscriptionPayment) -> DbResult<()> {
        sqlx::query(
            "UPDATE subscription_payment SET subscription_id = ?, user_id = ?, created = ?, expires = ?, amount = ?, currency = ?, payment_method = ?, payment_type = ?, external_data = ?, external_id = ?, is_paid = ?, rate = ?, tax = ?, processing_fee = ?, time_value = ?, metadata = ?, status = ? WHERE id = ?"
        )
        .bind(payment.subscription_id)
        .bind(payment.user_id)
        .bind(payment.created)
        .bind(payment.expires)
        .bind(payment.amount)
        .bind(&payment.currency)
        .bind(payment.payment_method)
        .bind(payment.payment_type)
        .bind(&payment.external_data)
        .bind(&payment.external_id)
        .bind(payment.is_paid)
        .bind(payment.rate)
        .bind(payment.tax)
        .bind(payment.processing_fee)
        .bind(payment.time_value)
        .bind(&payment.metadata)
        .bind(payment.status)
        .bind(&payment.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn settle_subscription_payment(
        &self,
        payment: &SubscriptionPayment,
        options: crate::SettleOptions,
    ) -> DbResult<crate::Settlement> {
        let policy = RetryPolicy::default()
            .with_min_delay(Duration::from_millis(20))
            .with_max_delay(Duration::from_millis(200))
            .with_max_retries(4);
        retry_async(policy, || async {
            self.try_settle_payment(payment, options)
                .await
                .map_err(|e| match is_lock_conflict(&e) {
                    true => OpError::Transient(e),
                    false => OpError::Fatal(e),
                })
        })
        .await
    }

    async fn last_paid_subscription_invoice(&self) -> DbResult<Option<SubscriptionPayment>> {
        Ok(sqlx::query_as(
            "SELECT * FROM subscription_payment WHERE is_paid = 1 ORDER BY created DESC LIMIT 1",
        )
        .fetch_optional(&self.db)
        .await?)
    }

    // Available IP Space
    async fn list_available_ip_space(&self) -> DbResult<Vec<AvailableIpSpace>> {
        Ok(
            sqlx::query_as("SELECT * FROM available_ip_space ORDER BY created DESC")
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_available_ip_space_paginated(
        &self,
        is_available: Option<bool>,
        is_reserved: Option<bool>,
        registry: Option<u8>,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AvailableIpSpace>, u64)> {
        let mut conditions: Vec<&str> = Vec::new();
        if is_available.is_some() {
            conditions.push("is_available = ?");
        }
        if is_reserved.is_some() {
            conditions.push("is_reserved = ?");
        }
        if registry.is_some() {
            conditions.push("registry = ?");
        }
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };

        let count_sql = format!("SELECT COUNT(*) FROM available_ip_space {}", where_clause);
        let data_sql = format!(
            "SELECT * FROM available_ip_space {} ORDER BY created DESC LIMIT ? OFFSET ?",
            where_clause
        );

        let mut count_q = sqlx::query_scalar(&count_sql);
        if let Some(v) = is_available {
            count_q = count_q.bind(v);
        }
        if let Some(v) = is_reserved {
            count_q = count_q.bind(v);
        }
        if let Some(v) = registry {
            count_q = count_q.bind(v);
        }
        let total: i64 = count_q.fetch_one(&self.db).await?;

        let mut data_q = sqlx::query_as(&data_sql);
        if let Some(v) = is_available {
            data_q = data_q.bind(v);
        }
        if let Some(v) = is_reserved {
            data_q = data_q.bind(v);
        }
        if let Some(v) = registry {
            data_q = data_q.bind(v);
        }
        data_q = data_q.bind(limit).bind(offset);
        let rows = data_q.fetch_all(&self.db).await?;

        Ok((rows, total as u64))
    }

    async fn get_available_ip_space(&self, id: u64) -> DbResult<AvailableIpSpace> {
        Ok(
            sqlx::query_as("SELECT * FROM available_ip_space WHERE id = ?")
                .bind(id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn get_available_ip_space_by_cidr(&self, cidr: &str) -> DbResult<AvailableIpSpace> {
        Ok(
            sqlx::query_as("SELECT * FROM available_ip_space WHERE cidr = ?")
                .bind(cidr)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn insert_available_ip_space(&self, space: &AvailableIpSpace) -> DbResult<u64> {
        let result = sqlx::query(
            "INSERT INTO available_ip_space (cidr, min_prefix_size, max_prefix_size, registry, external_id, is_available, is_reserved, metadata, company_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(&space.cidr)
        .bind(space.min_prefix_size)
        .bind(space.max_prefix_size)
        .bind(space.registry)
        .bind(&space.external_id)
        .bind(space.is_available)
        .bind(space.is_reserved)
        .bind(&space.metadata)
        .bind(space.company_id)
        .execute(&self.db)
        .await?;

        Ok(result.last_insert_id())
    }

    async fn update_available_ip_space(&self, space: &AvailableIpSpace) -> DbResult<()> {
        sqlx::query(
            "UPDATE available_ip_space SET cidr = ?, min_prefix_size = ?, max_prefix_size = ?, registry = ?, external_id = ?, is_available = ?, is_reserved = ?, metadata = ?, company_id = ? WHERE id = ?"
        )
        .bind(&space.cidr)
        .bind(space.min_prefix_size)
        .bind(space.max_prefix_size)
        .bind(space.registry)
        .bind(&space.external_id)
        .bind(space.is_available)
        .bind(space.is_reserved)
        .bind(&space.metadata)
        .bind(space.company_id)
        .bind(space.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn delete_available_ip_space(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM available_ip_space WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    // IP Space Pricing
    async fn list_ip_space_pricing_by_space(
        &self,
        available_ip_space_id: u64,
    ) -> DbResult<Vec<IpSpacePricing>> {
        Ok(
            sqlx::query_as("SELECT * FROM ip_space_pricing WHERE available_ip_space_id = ?")
                .bind(available_ip_space_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_ip_space_pricing_by_space_paginated(
        &self,
        available_ip_space_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<IpSpacePricing>, u64)> {
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ip_space_pricing WHERE available_ip_space_id = ?",
        )
        .bind(available_ip_space_id)
        .fetch_one(&self.db)
        .await?;
        let rows = sqlx::query_as(
            "SELECT * FROM ip_space_pricing WHERE available_ip_space_id = ? ORDER BY id DESC LIMIT ? OFFSET ?",
        )
        .bind(available_ip_space_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        Ok((rows, total as u64))
    }

    async fn get_ip_space_pricing(&self, id: u64) -> DbResult<IpSpacePricing> {
        Ok(
            sqlx::query_as("SELECT * FROM ip_space_pricing WHERE id = ?")
                .bind(id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn get_ip_space_pricing_by_prefix(
        &self,
        available_ip_space_id: u64,
        prefix_size: u16,
    ) -> DbResult<IpSpacePricing> {
        Ok(sqlx::query_as(
            "SELECT * FROM ip_space_pricing WHERE available_ip_space_id = ? AND prefix_size = ?",
        )
        .bind(available_ip_space_id)
        .bind(prefix_size)
        .fetch_one(&self.db)
        .await?)
    }

    async fn insert_ip_space_pricing(&self, pricing: &IpSpacePricing) -> DbResult<u64> {
        let result = sqlx::query(
            "INSERT INTO ip_space_pricing (available_ip_space_id, prefix_size, price_per_month, currency, setup_fee) VALUES (?, ?, ?, ?, ?)"
        )
        .bind(pricing.available_ip_space_id)
        .bind(pricing.prefix_size)
        .bind(pricing.price_per_month)
        .bind(&pricing.currency)
        .bind(pricing.setup_fee)
        .execute(&self.db)
        .await?;

        Ok(result.last_insert_id())
    }

    async fn update_ip_space_pricing(&self, pricing: &IpSpacePricing) -> DbResult<()> {
        sqlx::query(
            "UPDATE ip_space_pricing SET available_ip_space_id = ?, prefix_size = ?, price_per_month = ?, currency = ?, setup_fee = ? WHERE id = ?"
        )
        .bind(pricing.available_ip_space_id)
        .bind(pricing.prefix_size)
        .bind(pricing.price_per_month)
        .bind(&pricing.currency)
        .bind(pricing.setup_fee)
        .bind(pricing.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn delete_ip_space_pricing(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM ip_space_pricing WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    // IP Range Subscriptions
    async fn list_ip_range_subscriptions_by_line_item(
        &self,
        subscription_line_item_id: u64,
    ) -> DbResult<Vec<IpRangeSubscription>> {
        Ok(sqlx::query_as(
            "SELECT * FROM ip_range_subscription WHERE subscription_line_item_id = ?",
        )
        .bind(subscription_line_item_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_ip_range_subscriptions_by_line_items(
        &self,
        subscription_line_item_ids: &[u64],
    ) -> DbResult<Vec<IpRangeSubscription>> {
        if subscription_line_item_ids.is_empty() {
            return Ok(vec![]);
        }
        let mut query = sqlx::QueryBuilder::new(
            "SELECT * FROM ip_range_subscription WHERE subscription_line_item_id IN (",
        );
        let mut separated = query.separated(", ");
        for id in subscription_line_item_ids {
            separated.push_bind(id);
        }
        query.push(")");
        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn list_ip_range_subscriptions_by_subscription(
        &self,
        subscription_id: u64,
    ) -> DbResult<Vec<IpRangeSubscription>> {
        Ok(sqlx::query_as(
            "SELECT ips.* FROM ip_range_subscription ips
             INNER JOIN subscription_line_item sli ON ips.subscription_line_item_id = sli.id
             WHERE sli.subscription_id = ?",
        )
        .bind(subscription_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_ip_range_subscriptions_by_user(
        &self,
        user_id: u64,
    ) -> DbResult<Vec<IpRangeSubscription>> {
        Ok(sqlx::query_as(
            "SELECT ips.* FROM ip_range_subscription ips
             INNER JOIN subscription_line_item sli ON ips.subscription_line_item_id = sli.id
             INNER JOIN subscription s ON sli.subscription_id = s.id
             WHERE s.user_id = ?",
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_ip_range_subscriptions_by_space_paginated(
        &self,
        available_ip_space_id: u64,
        user_id: Option<u64>,
        is_active: Option<bool>,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<IpRangeSubscription>, u64)> {
        let mut extra = String::from("AND ips.available_ip_space_id = ?");
        if user_id.is_some() {
            extra.push_str(" AND s.user_id = ?");
        }
        if is_active.is_some() {
            extra.push_str(" AND ips.is_active = ?");
        }

        // Shared FROM/JOIN/WHERE; the count selects COUNT(*) (NOT `ips.*`) so
        // `fetch_one` always returns exactly one row — selecting `ips.*` and
        // fetching one scalar yields `RowNotFound` (a spurious 404) whenever a
        // space has zero subscriptions, and a wrong count otherwise.
        let from = "FROM ip_range_subscription ips \
                    INNER JOIN subscription_line_item sli ON ips.subscription_line_item_id = sli.id \
                    INNER JOIN subscription s ON sli.subscription_id = s.id \
                    WHERE 1=1";

        let count_sql = format!("SELECT COUNT(*) {} {}", from, extra);
        let data_sql = format!(
            "SELECT ips.* {} {} ORDER BY ips.id DESC LIMIT ? OFFSET ?",
            from, extra
        );

        let mut count_q = sqlx::query_scalar(&count_sql).bind(available_ip_space_id);
        if let Some(u) = user_id {
            count_q = count_q.bind(u);
        }
        if let Some(a) = is_active {
            count_q = count_q.bind(a);
        }
        let total: i64 = count_q.fetch_one(&self.db).await?;

        let mut data_q = sqlx::query_as(&data_sql).bind(available_ip_space_id);
        if let Some(u) = user_id {
            data_q = data_q.bind(u);
        }
        if let Some(a) = is_active {
            data_q = data_q.bind(a);
        }
        data_q = data_q.bind(limit).bind(offset);
        let rows = data_q.fetch_all(&self.db).await?;

        Ok((rows, total as u64))
    }

    async fn get_ip_range_subscription(&self, id: u64) -> DbResult<IpRangeSubscription> {
        Ok(
            sqlx::query_as("SELECT * FROM ip_range_subscription WHERE id = ?")
                .bind(id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn get_ip_range_subscription_by_cidr(&self, cidr: &str) -> DbResult<IpRangeSubscription> {
        Ok(
            sqlx::query_as("SELECT * FROM ip_range_subscription WHERE cidr = ?")
                .bind(cidr)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn insert_ip_range_subscription(
        &self,
        subscription: &IpRangeSubscription,
    ) -> DbResult<u64> {
        let result = sqlx::query(
            "INSERT INTO ip_range_subscription (subscription_line_item_id, available_ip_space_id, cidr, origin_asn, is_active, started_at, ended_at, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(subscription.subscription_line_item_id)
        .bind(subscription.available_ip_space_id)
        .bind(&subscription.cidr)
        .bind(subscription.origin_asn)
        .bind(subscription.is_active)
        .bind(subscription.started_at)
        .bind(subscription.ended_at)
        .bind(&subscription.metadata)
        .execute(&self.db)
        .await?;

        Ok(result.last_insert_id())
    }

    async fn update_ip_range_subscription(
        &self,
        subscription: &IpRangeSubscription,
    ) -> DbResult<()> {
        sqlx::query(
            "UPDATE ip_range_subscription SET subscription_line_item_id = ?, available_ip_space_id = ?, cidr = ?, origin_asn = ?, is_active = ?, started_at = ?, ended_at = ?, metadata = ? WHERE id = ?"
        )
        .bind(subscription.subscription_line_item_id)
        .bind(subscription.available_ip_space_id)
        .bind(&subscription.cidr)
        .bind(subscription.origin_asn)
        .bind(subscription.is_active)
        .bind(subscription.started_at)
        .bind(subscription.ended_at)
        .bind(&subscription.metadata)
        .bind(subscription.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn delete_ip_range_subscription(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM ip_range_subscription WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    // ========================================================================
    // ASN Subscriptions
    // ========================================================================

    async fn list_asn_subscriptions_by_line_item(
        &self,
        subscription_line_item_id: u64,
    ) -> DbResult<Vec<AsnSubscription>> {
        Ok(
            sqlx::query_as("SELECT * FROM asn_subscription WHERE subscription_line_item_id = ?")
                .bind(subscription_line_item_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_asn_subscriptions_by_line_items(
        &self,
        subscription_line_item_ids: &[u64],
    ) -> DbResult<Vec<AsnSubscription>> {
        if subscription_line_item_ids.is_empty() {
            return Ok(vec![]);
        }
        let mut query = sqlx::QueryBuilder::new(
            "SELECT * FROM asn_subscription WHERE subscription_line_item_id IN (",
        );
        let mut separated = query.separated(", ");
        for id in subscription_line_item_ids {
            separated.push_bind(id);
        }
        query.push(")");
        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn list_asn_subscriptions_by_subscription(
        &self,
        subscription_id: u64,
    ) -> DbResult<Vec<AsnSubscription>> {
        Ok(sqlx::query_as(
            "SELECT a.* FROM asn_subscription a
             INNER JOIN subscription_line_item sli ON a.subscription_line_item_id = sli.id
             WHERE sli.subscription_id = ?",
        )
        .bind(subscription_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_asn_subscriptions_by_user(&self, user_id: u64) -> DbResult<Vec<AsnSubscription>> {
        Ok(sqlx::query_as(
            "SELECT a.* FROM asn_subscription a
             INNER JOIN subscription_line_item sli ON a.subscription_line_item_id = sli.id
             INNER JOIN subscription s ON sli.subscription_id = s.id
             WHERE s.user_id = ?",
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_asn_subscriptions_paginated(
        &self,
        status: Option<AsnSubscriptionStatus>,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AsnSubscription>, u64)> {
        let extra = if status.is_some() {
            "WHERE status = ?"
        } else {
            "WHERE 1=1"
        };
        let count_sql = format!("SELECT COUNT(*) FROM asn_subscription {}", extra);
        let data_sql = format!(
            "SELECT * FROM asn_subscription {} ORDER BY id DESC LIMIT ? OFFSET ?",
            extra
        );

        let mut count_q = sqlx::query_scalar(&count_sql);
        if let Some(s) = status {
            count_q = count_q.bind(s);
        }
        let total: i64 = count_q.fetch_one(&self.db).await?;

        let mut data_q = sqlx::query_as(&data_sql);
        if let Some(s) = status {
            data_q = data_q.bind(s);
        }
        data_q = data_q.bind(limit).bind(offset);
        let rows = data_q.fetch_all(&self.db).await?;

        Ok((rows, total as u64))
    }

    async fn get_asn_subscription(&self, id: u64) -> DbResult<AsnSubscription> {
        Ok(
            sqlx::query_as("SELECT * FROM asn_subscription WHERE id = ?")
                .bind(id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn get_asn_subscription_by_asn(&self, asn: u32) -> DbResult<AsnSubscription> {
        Ok(
            sqlx::query_as("SELECT * FROM asn_subscription WHERE asn = ?")
                .bind(asn)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn insert_asn_subscription(&self, subscription: &AsnSubscription) -> DbResult<u64> {
        let result = sqlx::query(
            "INSERT INTO asn_subscription (subscription_line_item_id, registry, asn, status, assigned_at, is_active, ended_at, aut_num_ref, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(subscription.subscription_line_item_id)
        .bind(subscription.registry)
        .bind(subscription.asn)
        .bind(subscription.status)
        .bind(subscription.assigned_at)
        .bind(subscription.is_active)
        .bind(subscription.ended_at)
        .bind(&subscription.aut_num_ref)
        .bind(&subscription.metadata)
        .execute(&self.db)
        .await?;

        Ok(result.last_insert_id())
    }

    async fn update_asn_subscription(&self, subscription: &AsnSubscription) -> DbResult<()> {
        sqlx::query(
            "UPDATE asn_subscription SET subscription_line_item_id = ?, registry = ?, asn = ?, status = ?, assigned_at = ?, is_active = ?, ended_at = ?, aut_num_ref = ?, metadata = ? WHERE id = ?"
        )
        .bind(subscription.subscription_line_item_id)
        .bind(subscription.registry)
        .bind(subscription.asn)
        .bind(subscription.status)
        .bind(subscription.assigned_at)
        .bind(subscription.is_active)
        .bind(subscription.ended_at)
        .bind(&subscription.aut_num_ref)
        .bind(&subscription.metadata)
        .bind(subscription.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn delete_asn_subscription(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM asn_subscription WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    // ========================================================================
    // Payment Method Configuration
    // ========================================================================

    async fn list_payment_method_configs(&self) -> DbResult<Vec<PaymentMethodConfig>> {
        Ok(sqlx::query_as(
            "SELECT * FROM payment_method_config ORDER BY company_id, payment_method, name",
        )
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_payment_method_configs_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<PaymentMethodConfig>, u64)> {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM payment_method_config")
            .fetch_one(&self.db)
            .await?;
        let rows = sqlx::query_as(
            "SELECT * FROM payment_method_config ORDER BY company_id, payment_method, name LIMIT ? OFFSET ?",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        Ok((rows, total as u64))
    }

    async fn list_payment_method_configs_for_company(
        &self,
        company_id: u64,
    ) -> DbResult<Vec<PaymentMethodConfig>> {
        Ok(sqlx::query_as(
            "SELECT * FROM payment_method_config WHERE company_id = ? ORDER BY payment_method, name",
        )
        .bind(company_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_enabled_payment_method_configs_for_company(
        &self,
        company_id: u64,
    ) -> DbResult<Vec<PaymentMethodConfig>> {
        Ok(sqlx::query_as(
            "SELECT * FROM payment_method_config WHERE company_id = ? AND enabled = TRUE ORDER BY payment_method, name",
        )
        .bind(company_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn get_payment_method_config(&self, id: u64) -> DbResult<PaymentMethodConfig> {
        Ok(
            sqlx::query_as("SELECT * FROM payment_method_config WHERE id = ?")
                .bind(id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn get_payment_method_config_for_company(
        &self,
        company_id: u64,
        method: PaymentMethod,
    ) -> DbResult<PaymentMethodConfig> {
        Ok(sqlx::query_as(
            "SELECT * FROM payment_method_config WHERE company_id = ? AND payment_method = ?",
        )
        .bind(company_id)
        .bind(method)
        .fetch_one(&self.db)
        .await?)
    }

    async fn insert_payment_method_config(&self, config: &PaymentMethodConfig) -> DbResult<u64> {
        let result = sqlx::query(
            r#"
            INSERT INTO payment_method_config 
            (company_id, payment_method, name, enabled, provider_type, config, 
             processing_fee_rate, processing_fee_base, processing_fee_currency,
             min_amount, min_amount_currency, supported_currencies)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(config.company_id)
        .bind(config.payment_method)
        .bind(&config.name)
        .bind(config.enabled)
        .bind(&config.provider_type)
        .bind(&config.config)
        .bind(config.processing_fee_rate)
        .bind(config.processing_fee_base)
        .bind(&config.processing_fee_currency)
        .bind(config.min_amount)
        .bind(&config.min_amount_currency)
        .bind(&config.supported_currencies)
        .execute(&self.db)
        .await?;

        Ok(result.last_insert_id())
    }

    async fn update_payment_method_config(&self, config: &PaymentMethodConfig) -> DbResult<()> {
        sqlx::query(
            r#"
            UPDATE payment_method_config 
            SET company_id = ?, payment_method = ?, name = ?, enabled = ?, provider_type = ?, config = ?,
                processing_fee_rate = ?, processing_fee_base = ?, processing_fee_currency = ?,
                min_amount = ?, min_amount_currency = ?, supported_currencies = ?
            WHERE id = ?
            "#,
        )
        .bind(config.company_id)
        .bind(config.payment_method)
        .bind(&config.name)
        .bind(config.enabled)
        .bind(&config.provider_type)
        .bind(&config.config)
        .bind(config.processing_fee_rate)
        .bind(config.processing_fee_base)
        .bind(&config.processing_fee_currency)
        .bind(config.min_amount)
        .bind(&config.min_amount_currency)
        .bind(&config.supported_currencies)
        .bind(config.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn delete_payment_method_config(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM payment_method_config WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn get_referral_by_user(&self, user_id: u64) -> DbResult<Referral> {
        Ok(sqlx::query_as("SELECT * FROM referral WHERE user_id = ?")
            .bind(user_id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_referral_by_code(&self, code: &str) -> DbResult<Referral> {
        Ok(sqlx::query_as("SELECT * FROM referral WHERE code = ?")
            .bind(code)
            .fetch_one(&self.db)
            .await?)
    }

    async fn insert_referral(&self, referral: &Referral) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO referral (user_id, code, address, mode, referral_rate, payout_threshold, auto_payout_approved) VALUES (?, ?, ?, ?, ?, ?, ?) returning id",
        )
        .bind(referral.user_id)
        .bind(&referral.code)
        .bind(&referral.address)
        .bind(referral.mode)
        .bind(referral.referral_rate)
        .bind(referral.payout_threshold)
        .bind(referral.auto_payout_approved)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn update_referral(&self, referral: &Referral) -> DbResult<()> {
        let mut tx = self.db.begin().await?;

        // Read the current code so we can cascade a rename onto the VMs that
        // recorded it at ordering time, preserving historical attribution.
        let old_code: Option<String> = sqlx::query_scalar("SELECT code FROM referral WHERE id = ?")
            .bind(referral.id)
            .fetch_optional(&mut *tx)
            .await?;

        sqlx::query(
            "UPDATE referral SET code = ?, address = ?, mode = ?, referral_rate = ?, payout_threshold = ? WHERE id = ?",
        )
        .bind(&referral.code)
        .bind(&referral.address)
        .bind(referral.mode)
        .bind(referral.referral_rate)
        .bind(referral.payout_threshold)
        .bind(referral.id)
        .execute(&mut *tx)
        .await?;

        // If the code changed, re-point every VM that used the old code so its
        // referral usage/commission stays attributed to this enrollment.
        if let Some(old_code) = old_code {
            if old_code != referral.code {
                sqlx::query("UPDATE vm SET ref_code = ? WHERE ref_code = ?")
                    .bind(&referral.code)
                    .bind(&old_code)
                    .execute(&mut *tx)
                    .await?;
            }
        }

        tx.commit().await?;
        Ok(())
    }

    async fn delete_referral(&self, referral_id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM referral WHERE id = ?")
            .bind(referral_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn list_all_referrals(&self) -> DbResult<Vec<Referral>> {
        Ok(sqlx::query_as("SELECT * FROM referral ORDER BY id")
            .fetch_all(&self.db)
            .await?)
    }

    async fn delete_referral_payout(&self, payout_id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM referral_payout WHERE id = ?")
            .bind(payout_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn insert_referral_payout(&self, payout: &ReferralPayout) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO referral_payout (referral_id, amount, fee, currency, sent_amount, \
             sent_fee, sent_currency, rate, rate_collected, mode, output) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) returning id",
        )
        .bind(payout.referral_id)
        .bind(payout.amount)
        .bind(payout.fee)
        .bind(&payout.currency)
        .bind(payout.sent_amount)
        .bind(payout.sent_fee)
        .bind(&payout.sent_currency)
        .bind(payout.rate)
        .bind(payout.rate_collected)
        .bind(payout.mode)
        .bind(&payout.output)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn update_referral_payout(&self, payout: &ReferralPayout) -> DbResult<()> {
        sqlx::query(
            "UPDATE referral_payout SET is_paid = ?, mode = ?, output = ?, pre_image = ?, \
             fee = ?, sent_fee = ? WHERE id = ?",
        )
        .bind(payout.is_paid)
        .bind(payout.mode)
        .bind(&payout.output)
        .bind(&payout.pre_image)
        .bind(payout.fee)
        .bind(payout.sent_fee)
        .bind(payout.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn list_referral_payouts(&self, referral_id: u64) -> DbResult<Vec<ReferralPayout>> {
        Ok(sqlx::query_as(
            "SELECT * FROM referral_payout WHERE referral_id = ? ORDER BY created DESC",
        )
        .bind(referral_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_referral_usage(&self, code: &str) -> DbResult<Vec<ReferralCostUsage>> {
        Ok(sqlx::query_as(
&format!("{REFERRAL_USAGE_SELECT} {REFERRAL_USAGE_FROM} AND v.ref_code = ? ORDER BY sp.created DESC"),
        )
        .bind(code)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_referral_usage_paginated(
        &self,
        code: &str,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<ReferralCostUsage>, u64)> {
        let rows = sqlx::query_as(
&format!(
            "{REFERRAL_USAGE_SELECT} {REFERRAL_USAGE_FROM} AND v.ref_code = ? ORDER BY sp.created DESC LIMIT ? OFFSET ?"
        ),
        )
        .bind(code)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        // Total row count mirrors the same joins/filters as the page query.
        let total: i64 = sqlx::query_scalar(&format!(
            "SELECT COUNT(*) {REFERRAL_USAGE_FROM} AND v.ref_code = ?"
        ))
        .bind(code)
        .fetch_one(&self.db)
        .await?;

        Ok((rows, total as u64))
    }

    async fn count_failed_referrals(&self, code: &str) -> DbResult<u64> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM vm v
             LEFT JOIN referral r ON r.code = v.ref_code
             WHERE v.ref_code = ?
               AND (r.user_id IS NULL OR r.user_id <> v.user_id)
               AND NOT EXISTS (
                   SELECT 1
                   FROM subscription_payment sp
                   JOIN subscription_line_item sli ON sli.subscription_id = sp.subscription_id
                       AND sli.subscription_type = 3
                   WHERE v.subscription_line_item_id = sli.id AND sp.is_paid = 1
               )",
        )
        .bind(code)
        .fetch_one(&self.db)
        .await?;
        Ok(count as u64)
    }

    // ========================================================================
    // Discounts
    // ========================================================================

    async fn get_discount(&self, id: u64) -> DbResult<Discount> {
        Ok(sqlx::query_as("SELECT * FROM discount WHERE id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_discount_by_code(&self, code: &str) -> DbResult<Discount> {
        Ok(sqlx::query_as("SELECT * FROM discount WHERE code = ?")
            .bind(code)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_discounts_paginated(
        &self,
        company_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<Discount>, u64)> {
        let rows = sqlx::query_as(
            "SELECT * FROM discount WHERE company_id = ? ORDER BY id DESC LIMIT ? OFFSET ?",
        )
        .bind(company_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM discount WHERE company_id = ?")
            .bind(company_id)
            .fetch_one(&self.db)
            .await?;
        Ok((rows, total as u64))
    }

    async fn insert_discount(&self, discount: &Discount) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO discount (company_id, code, name, rule, valid_from, valid_to, usage_limit, per_user_limit, active) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(discount.company_id)
        .bind(&discount.code)
        .bind(&discount.name)
        .bind(&discount.rule)
        .bind(discount.valid_from)
        .bind(discount.valid_to)
        .bind(discount.usage_limit)
        .bind(discount.per_user_limit)
        .bind(discount.active)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn update_discount(&self, discount: &Discount) -> DbResult<()> {
        sqlx::query(
            "UPDATE discount SET code = ?, name = ?, rule = ?, valid_from = ?, valid_to = ?, \
             usage_limit = ?, per_user_limit = ?, active = ? WHERE id = ?",
        )
        .bind(&discount.code)
        .bind(&discount.name)
        .bind(&discount.rule)
        .bind(discount.valid_from)
        .bind(discount.valid_to)
        .bind(discount.usage_limit)
        .bind(discount.per_user_limit)
        .bind(discount.active)
        .bind(discount.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn delete_discount(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM discount WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn count_discount_redemptions(&self, discount_id: u64, user_id: u64) -> DbResult<u64> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM discount_redemption \
             WHERE discount_id = ? AND user_id = ? AND settled = 1",
        )
        .bind(discount_id)
        .bind(user_id)
        .fetch_one(&self.db)
        .await?;
        Ok(count as u64)
    }

    async fn insert_discount_redemption(&self, redemption: &DiscountRedemption) -> DbResult<()> {
        // INSERT IGNORE against uk_discount_redemption_payment: a payment
        // carries at most one discount, so a repeated call is a no-op rather
        // than a second row.
        sqlx::query(
            "INSERT IGNORE INTO discount_redemption \
             (discount_id, user_id, subscription_payment_id, amount_off, currency, settled) \
             VALUES (?, ?, ?, ?, ?, 0)",
        )
        .bind(redemption.discount_id)
        .bind(redemption.user_id)
        .bind(&redemption.subscription_payment_id)
        .bind(redemption.amount_off)
        .bind(&redemption.currency)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn get_discount_redemption_by_payment(
        &self,
        subscription_payment_id: &Vec<u8>,
    ) -> DbResult<Option<DiscountRedemption>> {
        Ok(
            sqlx::query_as("SELECT * FROM discount_redemption WHERE subscription_payment_id = ?")
                .bind(subscription_payment_id)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn get_discount_redemptions_by_payments(
        &self,
        subscription_payment_ids: &[Vec<u8>],
    ) -> DbResult<Vec<DiscountRedemptionWithCode>> {
        // `IN ()` is a syntax error in MySQL, and an empty set has no rows.
        if subscription_payment_ids.is_empty() {
            return Ok(vec![]);
        }
        let mut query = QueryBuilder::new(
            "SELECT r.*, d.code AS discount_code FROM discount_redemption r \
             JOIN discount d ON d.id = r.discount_id \
             WHERE r.subscription_payment_id IN (",
        );
        let mut sep = query.separated(", ");
        for id in subscription_payment_ids {
            sep.push_bind(id);
        }
        query.push(")");
        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn settle_discount_redemption(
        &self,
        subscription_payment_id: &Vec<u8>,
    ) -> DbResult<Option<DiscountRedemption>> {
        let mut tx = self.db.begin().await?;

        // `settled = 0` in the predicate is what makes this idempotent: a
        // replayed settlement matches no row and increments nothing.
        let settled = sqlx::query(
            "UPDATE discount_redemption SET settled = 1, settled_at = NOW() \
             WHERE subscription_payment_id = ? AND settled = 0",
        )
        .bind(subscription_payment_id)
        .execute(&mut *tx)
        .await?;
        if settled.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(None);
        }

        let row: DiscountRedemption =
            sqlx::query_as("SELECT * FROM discount_redemption WHERE subscription_payment_id = ?")
                .bind(subscription_payment_id)
                .fetch_one(&mut *tx)
                .await?;

        sqlx::query("UPDATE discount SET used_count = used_count + 1 WHERE id = ?")
            .bind(row.discount_id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(Some(row))
    }

    async fn list_discount_redemptions_paginated(
        &self,
        discount_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<DiscountRedemption>, u64)> {
        let rows = sqlx::query_as(
            "SELECT * FROM discount_redemption WHERE discount_id = ? ORDER BY id DESC LIMIT ? OFFSET ?",
        )
        .bind(discount_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM discount_redemption WHERE discount_id = ?")
                .bind(discount_id)
                .fetch_one(&self.db)
                .await?;
        Ok((rows, total as u64))
    }

    async fn sum_discount_redemptions(&self, discount_id: u64) -> DbResult<Vec<(String, u64)>> {
        // CAST because MySQL types SUM() as DECIMAL, which sqlx will not decode
        // into an integer (the same reason the EXISTS query at the top of this
        // file avoids SUM).
        Ok(sqlx::query_as(
            "SELECT currency, CAST(COALESCE(SUM(amount_off), 0) AS UNSIGNED) AS total \
             FROM discount_redemption WHERE discount_id = ? AND settled = 1 \
             GROUP BY currency ORDER BY currency",
        )
        .bind(discount_id)
        .fetch_all(&self.db)
        .await?)
    }

    // ========================================================================
    // Account credit
    // ========================================================================

    async fn get_account_credit(&self, user_id: u64, currency: &str) -> DbResult<AccountCredit> {
        let row: Option<AccountCredit> = sqlx::query_as(
            "SELECT user_id, balance, currency, auto_apply, updated \
             FROM account_credit WHERE user_id = ? AND currency = ?",
        )
        .bind(user_id)
        .bind(currency)
        .fetch_optional(&self.db)
        .await?;
        if let Some(row) = row {
            return Ok(row);
        }
        let auto_apply: Option<bool> =
            sqlx::query_scalar("SELECT MAX(auto_apply) FROM account_credit WHERE user_id = ?")
                .bind(user_id)
                .fetch_one(&self.db)
                .await?;
        Ok(AccountCredit {
            user_id,
            balance: 0,
            currency: currency.to_string(),
            auto_apply: auto_apply.unwrap_or(false),
            updated: Utc::now(),
        })
    }

    async fn list_account_credits(&self, user_id: u64) -> DbResult<Vec<AccountCredit>> {
        Ok(sqlx::query_as(
            "SELECT user_id, balance, currency, auto_apply, updated \
             FROM account_credit WHERE user_id = ? ORDER BY currency",
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn set_account_credit_auto_apply(&self, user_id: u64, auto_apply: bool) -> DbResult<()> {
        let updated = sqlx::query(
            "UPDATE account_credit SET auto_apply = ?, updated = NOW() WHERE user_id = ?",
        )
        .bind(auto_apply)
        .bind(user_id)
        .execute(&self.db)
        .await?;
        if updated.rows_affected() == 0 {
            sqlx::query(
                "INSERT INTO account_credit (user_id, balance, currency, auto_apply) \
                 VALUES (?, 0, 'BTC', ?) \
                 ON DUPLICATE KEY UPDATE auto_apply = VALUES(auto_apply), updated = NOW()",
            )
            .bind(user_id)
            .bind(auto_apply)
            .execute(&self.db)
            .await?;
        }
        Ok(())
    }

    async fn get_account_credit_reserved(&self, user_id: u64, currency: &str) -> DbResult<u64> {
        account_credit_reserved(&self.db, user_id, currency, None).await
    }

    async fn insert_refund_to_credit(
        &self,
        refund: &SubscriptionPayment,
        credits: &[(String, u64)],
        note: Option<&str>,
    ) -> DbResult<bool> {
        let mut tx = self.db.begin().await?;
        let mut balances = Vec::new();
        let mut sorted: Vec<&(String, u64)> = credits.iter().filter(|(_, c)| *c > 0).collect();
        sorted.sort();
        for (currency, credit) in sorted {
            let balance = lock_account_credit(&mut tx, refund.user_id, currency).await?;
            balances.push((currency, *credit, balance));
        }
        let exists: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT id FROM subscription_payment WHERE id = ?")
                .bind(&refund.id)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_some() {
            tx.rollback().await?;
            return Ok(false);
        }
        insert_subscription_payment_with(&mut *tx, refund).await?;
        for (currency, credit, balance) in balances {
            let new_balance = balance.checked_add(credit).ok_or_else(|| {
                anyhow!(
                    "account credit balance overflow for user {}",
                    refund.user_id
                )
            })?;
            sqlx::query(
                "UPDATE account_credit SET balance = ?, updated = NOW() \
                 WHERE user_id = ? AND currency = ?",
            )
            .bind(new_balance)
            .bind(refund.user_id)
            .bind(currency)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO account_credit_event \
                 (user_id, kind, amount, currency, subscription_payment_id, note) \
                 VALUES (?, 'refund', ?, ?, ?, ?)",
            )
            .bind(refund.user_id)
            .bind(i64::try_from(credit).map_err(|_| anyhow!("refund credit too large"))?)
            .bind(currency)
            .bind(&refund.id)
            .bind(note)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn adjust_account_credit(
        &self,
        user_id: u64,
        currency: &str,
        delta: i64,
        kind: &str,
        note: Option<&str>,
    ) -> DbResult<AccountCredit> {
        if delta == 0 {
            return self.get_account_credit(user_id, currency).await;
        }
        let mut tx = self.db.begin().await?;
        let balance = lock_account_credit(&mut tx, user_id, currency).await?;
        let new_balance = if delta > 0 {
            balance
                .checked_add(delta.unsigned_abs())
                .ok_or_else(|| anyhow!("account credit balance overflow for user {user_id}"))?
        } else {
            let reserved = account_credit_reserved(&mut *tx, user_id, currency, None).await?;
            let available = balance.saturating_sub(reserved);
            if delta.unsigned_abs() > available {
                tx.rollback().await?;
                return Err(anyhow!(
                    "account credit for user {user_id} has {available} unreserved, cannot remove {}",
                    delta.unsigned_abs()
                )
                .into());
            }
            balance - delta.unsigned_abs()
        };
        sqlx::query(
            "UPDATE account_credit SET balance = ?, updated = NOW() \
             WHERE user_id = ? AND currency = ?",
        )
        .bind(new_balance)
        .bind(user_id)
        .bind(currency)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO account_credit_event (user_id, kind, amount, currency, note) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(user_id)
        .bind(kind)
        .bind(delta)
        .bind(currency)
        .bind(note)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.get_account_credit(user_id, currency).await
    }

    async fn list_account_credit_events_in_currency(
        &self,
        user_id: u64,
        currency: &str,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AccountCreditEvent>, u64)> {
        let rows = sqlx::query_as(
            "SELECT * FROM account_credit_event WHERE user_id = ? AND currency = ? \
             ORDER BY created DESC, id DESC LIMIT ? OFFSET ?",
        )
        .bind(user_id)
        .bind(currency)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM account_credit_event WHERE user_id = ? AND currency = ?",
        )
        .bind(user_id)
        .bind(currency)
        .fetch_one(&self.db)
        .await?;
        Ok((rows, total as u64))
    }

    async fn list_account_credit_events(
        &self,
        user_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AccountCreditEvent>, u64)> {
        let rows = sqlx::query_as(
            "SELECT * FROM account_credit_event WHERE user_id = ? \
             ORDER BY created DESC, id DESC LIMIT ? OFFSET ?",
        )
        .bind(user_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM account_credit_event WHERE user_id = ?")
                .bind(user_id)
                .fetch_one(&self.db)
                .await?;
        Ok((rows, total as u64))
    }

    async fn list_account_credit_events_by_kind(
        &self,
        kind: &str,
        currency: &str,
        since: DateTime<Utc>,
    ) -> DbResult<Vec<AccountCreditEvent>> {
        Ok(sqlx::query_as(
            "SELECT * FROM account_credit_event WHERE kind = ? AND currency = ? AND created >= ? \
             ORDER BY created, id",
        )
        .bind(kind)
        .bind(currency)
        .bind(since)
        .fetch_all(&self.db)
        .await?)
    }

    async fn reserve_account_credit(&self, debit: &AccountCreditDebit) -> DbResult<Option<u64>> {
        let mut tx = self.db.begin().await?;
        let balance = lock_account_credit(&mut tx, debit.user_id, &debit.currency).await?;
        let reserved =
            account_credit_reserved(&mut *tx, debit.user_id, &debit.currency, None).await?;
        if balance.saturating_sub(reserved) < debit.amount {
            tx.rollback().await?;
            return Ok(None);
        }
        let res = sqlx::query(
            "INSERT INTO account_credit_debit \
             (user_id, amount, currency, payment_amount, settled, expires) \
             VALUES (?, ?, ?, ?, 0, ?) RETURNING id",
        )
        .bind(debit.user_id)
        .bind(debit.amount)
        .bind(&debit.currency)
        .bind(debit.payment_amount)
        .bind(debit.expires)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(res.try_get(0)?))
    }

    async fn attach_account_credit_debit(
        &self,
        id: u64,
        subscription_payment_id: &Vec<u8>,
        expires: DateTime<Utc>,
    ) -> DbResult<()> {
        sqlx::query(
            "UPDATE account_credit_debit SET subscription_payment_id = ?, expires = ? \
             WHERE id = ? AND settled = 0",
        )
        .bind(subscription_payment_id)
        .bind(expires)
        .bind(id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn release_account_credit_debit(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM account_credit_debit WHERE id = ? AND settled = 0")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn list_account_credit_debits_by_payment(
        &self,
        subscription_payment_id: &Vec<u8>,
    ) -> DbResult<Vec<AccountCreditDebit>> {
        Ok(sqlx::query_as(
            "SELECT * FROM account_credit_debit WHERE subscription_payment_id = ? ORDER BY id",
        )
        .bind(subscription_payment_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn insert_account_credit_topup(&self, topup: &AccountCreditTopup) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO account_credit_topup \
             (user_id, amount, currency, payment_method, invoice_hash, external_data, \
              external_id, is_paid) \
             VALUES (?, ?, ?, ?, ?, ?, ?, 0) RETURNING id",
        )
        .bind(topup.user_id)
        .bind(topup.amount)
        .bind(&topup.currency)
        .bind(topup.payment_method)
        .bind(&topup.invoice_hash)
        .bind(&topup.external_data)
        .bind(&topup.external_id)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn get_account_credit_topup_by_hash(
        &self,
        invoice_hash: &Vec<u8>,
    ) -> DbResult<Option<AccountCreditTopup>> {
        Ok(
            sqlx::query_as("SELECT * FROM account_credit_topup WHERE invoice_hash = ?")
                .bind(invoice_hash)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn get_account_credit_topup_by_ext_id(
        &self,
        external_id: &str,
    ) -> DbResult<Option<AccountCreditTopup>> {
        Ok(
            sqlx::query_as("SELECT * FROM account_credit_topup WHERE external_id = ?")
                .bind(external_id)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn list_account_credit_topups_by_method(
        &self,
        method: PaymentMethod,
    ) -> DbResult<Vec<AccountCreditTopup>> {
        Ok(
            sqlx::query_as("SELECT * FROM account_credit_topup WHERE payment_method = ?")
                .bind(method)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn set_account_credit_topup_deposit(
        &self,
        id: u64,
        external_id: &str,
        amount: u64,
    ) -> DbResult<()> {
        sqlx::query(
            "UPDATE account_credit_topup SET external_id = ?, amount = ? \
             WHERE id = ? AND is_paid = 0",
        )
        .bind(external_id)
        .bind(amount)
        .bind(id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn get_account_credit_topup(&self, id: u64) -> DbResult<Option<AccountCreditTopup>> {
        Ok(
            sqlx::query_as("SELECT * FROM account_credit_topup WHERE id = ?")
                .bind(id)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn settle_account_credit_topup_noted(
        &self,
        id: u64,
        credit_currency: &str,
        credit_amount: u64,
        note: Option<&str>,
    ) -> DbResult<Option<AccountCreditTopup>> {
        let owner: Option<u64> = sqlx::query_scalar(
            "SELECT user_id FROM account_credit_topup WHERE id = ? AND is_paid = 0",
        )
        .bind(id)
        .fetch_optional(&self.db)
        .await?;
        let Some(user_id) = owner else {
            return Ok(None);
        };
        let mut tx = self.db.begin().await?;
        let balance = lock_account_credit(&mut tx, user_id, credit_currency).await?;
        let paid = sqlx::query(
            "UPDATE account_credit_topup SET is_paid = 1, paid_at = NOW(), \
             credit_currency = ?, credit_amount = ? WHERE id = ? AND is_paid = 0",
        )
        .bind(credit_currency)
        .bind(credit_amount)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        if paid.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(None);
        }
        let topup: AccountCreditTopup =
            sqlx::query_as("SELECT * FROM account_credit_topup WHERE id = ?")
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        sqlx::query(
            "UPDATE account_credit SET balance = ?, updated = NOW() \
             WHERE user_id = ? AND currency = ?",
        )
        .bind(balance + credit_amount)
        .bind(topup.user_id)
        .bind(credit_currency)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO account_credit_event (user_id, kind, amount, currency, note) \
             VALUES (?, 'topup', ?, ?, ?)",
        )
        .bind(topup.user_id)
        .bind(i64::try_from(credit_amount).map_err(|e| anyhow!(e))?)
        .bind(credit_currency)
        .bind(note)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(topup))
    }

    async fn list_unpaid_account_credit_topups(
        &self,
        user_id: u64,
    ) -> DbResult<Vec<AccountCreditTopup>> {
        Ok(sqlx::query_as(
            "SELECT * FROM account_credit_topup WHERE user_id = ? AND is_paid = 0 \
             ORDER BY created DESC, id DESC",
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_account_credit_topups(
        &self,
        user_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AccountCreditTopup>, u64)> {
        let rows = sqlx::query_as(
            "SELECT * FROM account_credit_topup WHERE user_id = ? \
             ORDER BY created DESC, id DESC LIMIT ? OFFSET ?",
        )
        .bind(user_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM account_credit_topup WHERE user_id = ?")
                .bind(user_id)
                .fetch_one(&self.db)
                .await?;
        Ok((rows, total as u64))
    }

    async fn get_onchain_address_owner(
        &self,
        address: &str,
    ) -> DbResult<Option<OnchainAddressOwner>> {
        Ok(
            sqlx::query_as("SELECT * FROM onchain_address_owner WHERE address_hash = ?")
                .bind(crate::onchain_address_hash(address))
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn list_pending_onchain_address_owners(
        &self,
        user_id: u64,
    ) -> DbResult<Vec<OnchainAddressOwner>> {
        Ok(sqlx::query_as(
            "SELECT * FROM onchain_address_owner WHERE user_id = ? \
             AND notified_outpoint IS NOT NULL \
             AND NOT (notified_outpoint <=> credited_outpoint) ORDER BY id",
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn mark_onchain_address_owner_notified(&self, id: u64, outpoint: &str) -> DbResult<bool> {
        let r = sqlx::query(
            "UPDATE onchain_address_owner SET notified_outpoint = ? \
             WHERE id = ? AND (notified_outpoint IS NULL OR notified_outpoint = credited_outpoint) \
             AND (credited_outpoint IS NULL OR credited_outpoint <> ?)",
        )
        .bind(outpoint)
        .bind(id)
        .bind(outpoint)
        .execute(&self.db)
        .await?;
        Ok(r.rows_affected() > 0)
    }

    async fn credit_onchain_address_owner(
        &self,
        id: u64,
        outpoint: &str,
        amount_msat: u64,
        note: &str,
    ) -> DbResult<Option<u64>> {
        let mut tx = self.db.begin().await?;
        let owner: Option<(u64, PaymentMethod)> = sqlx::query_as(
            "SELECT user_id, payment_method FROM onchain_address_owner WHERE id = ? FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((user_id, payment_method)) = owner else {
            tx.rollback().await?;
            return Ok(None);
        };
        let inserted = sqlx::query(
            "INSERT IGNORE INTO account_credit_topup \
             (user_id, amount, currency, payment_method, invoice_hash, external_data, external_id, \
              is_paid, paid_at, credit_currency, credit_amount) \
             VALUES (?, ?, 'BTC', ?, ?, '', ?, 1, NOW(), 'BTC', ?)",
        )
        .bind(user_id)
        .bind(amount_msat)
        .bind(payment_method)
        .bind(crate::onchain_address_hash(&format!("late:{outpoint}")))
        .bind(outpoint)
        .bind(amount_msat)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(None);
        }
        let balance = lock_account_credit(&mut tx, user_id, "BTC").await?;
        let new_balance = balance + amount_msat;
        sqlx::query(
            "UPDATE account_credit SET balance = ?, updated = NOW() \
             WHERE user_id = ? AND currency = 'BTC'",
        )
        .bind(new_balance)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO account_credit_event (user_id, kind, amount, currency, note) \
             VALUES (?, 'topup', ?, 'BTC', ?)",
        )
        .bind(user_id)
        .bind(i64::try_from(amount_msat).map_err(|e| anyhow!(e))?)
        .bind(note)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE onchain_address_owner SET status = ?, credited_outpoint = ?, \
             notified_outpoint = ? WHERE id = ?",
        )
        .bind(OnchainAddressOwnerStatus::Credited)
        .bind(outpoint)
        .bind(outpoint)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(new_balance))
    }

    async fn create_scruple_wallet(
        &self,
        company_id: u64,
        seed: &EncryptedString,
        paid_index: u32,
        floor_index: u32,
    ) -> DbResult<bool> {
        crate::EncryptionContext::get()
            .map_err(|_| anyhow!("Database encryption must be configured to store a seed"))?;
        let r = sqlx::query(
            "INSERT IGNORE INTO scruple_wallet \
             (company_id, seed, next_index, floor_index, paid_index) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(company_id)
        .bind(seed)
        .bind(floor_index)
        .bind(floor_index)
        .bind(paid_index)
        .execute(&self.db)
        .await?;
        Ok(r.rows_affected() > 0)
    }

    async fn get_scruple_wallet(&self, company_id: u64) -> DbResult<Option<ScrupleWallet>> {
        Ok(
            sqlx::query_as("SELECT * FROM scruple_wallet WHERE company_id = ?")
                .bind(company_id)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn advance_scruple_wallet(
        &self,
        company_id: u64,
        paid_index: u32,
        floor_index: u32,
    ) -> DbResult<()> {
        sqlx::query(
            "UPDATE scruple_wallet SET paid_index = GREATEST(paid_index, ?), \
             floor_index = GREATEST(floor_index, ?), next_index = GREATEST(next_index, ?) \
             WHERE company_id = ?",
        )
        .bind(paid_index)
        .bind(floor_index)
        .bind(floor_index)
        .bind(company_id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn last_paid_scruple_index(&self, company_id: u64) -> DbResult<Option<u32>> {
        Ok(sqlx::query_scalar(
            "SELECT MAX(a.derivation_index) FROM scruple_deposit d \
             JOIN scruple_address a ON a.id = d.scruple_address_id \
             WHERE a.company_id = ? AND d.status <> ?",
        )
        .bind(company_id)
        .bind(ScrupleDepositStatus::Reverted)
        .fetch_one(&self.db)
        .await?)
    }

    async fn reserve_scruple_index(&self, company_id: u64) -> DbResult<Option<u32>> {
        let Some(wallet) = self.get_scruple_wallet(company_id).await? else {
            return Ok(None);
        };
        let limit = wallet.issue_limit(self.last_paid_scruple_index(company_id).await?);
        let r = sqlx::query(
            "UPDATE scruple_wallet SET next_index = LAST_INSERT_ID(next_index) + 1 \
             WHERE company_id = ? AND next_index < ?",
        )
        .bind(company_id)
        .bind(limit)
        .execute(&self.db)
        .await?;
        if r.rows_affected() == 0 {
            return Ok(None);
        }
        Ok(Some(
            u32::try_from(r.last_insert_id()).map_err(|e| anyhow!(e))?,
        ))
    }

    async fn insert_scruple_address(
        &self,
        company_id: u64,
        derivation_index: u32,
        address: &str,
        reference: &[u8],
    ) -> DbResult<()> {
        sqlx::query(
            "INSERT INTO scruple_address (company_id, derivation_index, address, reference) \
             VALUES (?, ?, ?, ?)",
        )
        .bind(company_id)
        .bind(derivation_index)
        .bind(address)
        .bind(reference)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn set_scruple_quote(&self, address: &str, quote: &ScrupleQuote) -> DbResult<()> {
        sqlx::query(
            "UPDATE scruple_address SET user_id = ?, price_msat = ?, quoted_grains = ?, \
             quote_expires = ? WHERE address = ?",
        )
        .bind(quote.user_id)
        .bind(quote.price_msat)
        .bind(quote.grains)
        .bind(quote.expires)
        .bind(address)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn get_scruple_address(&self, address: &str) -> DbResult<Option<ScrupleAddress>> {
        Ok(
            sqlx::query_as("SELECT * FROM scruple_address WHERE address = ?")
                .bind(address)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn list_scruple_addresses(
        &self,
        company_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<ScrupleAddress>, u64)> {
        let rows = sqlx::query_as(
            "SELECT * FROM scruple_address WHERE company_id = ? \
             ORDER BY derivation_index DESC LIMIT ? OFFSET ?",
        )
        .bind(company_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM scruple_address WHERE company_id = ?")
                .bind(company_id)
                .fetch_one(&self.db)
                .await?;
        Ok((rows, total as u64))
    }

    async fn insert_scruple_deposit(&self, deposit: &ScrupleDeposit) -> DbResult<ScrupleDeposit> {
        sqlx::query(
            "INSERT INTO scruple_deposit \
             (scruple_address_id, txid, vout, grains, value_msat, status) \
             VALUES (?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE id = id",
        )
        .bind(deposit.scruple_address_id)
        .bind(&deposit.txid)
        .bind(deposit.vout)
        .bind(deposit.grains)
        .bind(deposit.value_msat)
        .bind(deposit.status)
        .execute(&self.db)
        .await?;
        self.get_scruple_deposit(&deposit.txid, deposit.vout)
            .await?
            .ok_or(DbError::Unknown)
    }

    async fn get_scruple_deposit(&self, txid: &str, vout: u32) -> DbResult<Option<ScrupleDeposit>> {
        Ok(sqlx::query_as(
            "SELECT d.*, a.address, a.user_id, a.reference FROM scruple_deposit d \
             JOIN scruple_address a ON a.id = d.scruple_address_id WHERE d.txid = ? AND d.vout = ?",
        )
        .bind(txid)
        .bind(vout)
        .fetch_optional(&self.db)
        .await?)
    }

    async fn set_scruple_deposit_status(
        &self,
        id: u64,
        status: ScrupleDepositStatus,
    ) -> DbResult<()> {
        sqlx::query(
            "UPDATE scruple_deposit SET status = ?, \
             settled = IF(?, COALESCE(settled, NOW()), settled) WHERE id = ?",
        )
        .bind(status)
        .bind(status == ScrupleDepositStatus::Settled)
        .bind(id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn list_detected_scruple_deposits(&self, user_id: u64) -> DbResult<Vec<ScrupleDeposit>> {
        Ok(sqlx::query_as(
            "SELECT d.*, a.address, a.user_id, a.reference FROM scruple_deposit d \
             JOIN scruple_address a ON a.id = d.scruple_address_id \
             WHERE a.user_id = ? AND d.status = ? ORDER BY d.id",
        )
        .bind(user_id)
        .bind(ScrupleDepositStatus::Detected)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_scruple_deposits(
        &self,
        company_id: u64,
        status: Option<ScrupleDepositStatus>,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<ScrupleDeposit>, u64)> {
        let from = "FROM scruple_deposit d JOIN scruple_address a ON a.id = d.scruple_address_id \
                    WHERE a.company_id = ? AND (? IS NULL OR d.status = ?)";
        let rows = sqlx::query_as(&format!(
            "SELECT d.*, a.address, a.user_id, a.reference {from} ORDER BY d.id DESC LIMIT ? OFFSET ?"
        ))
        .bind(company_id)
        .bind(status)
        .bind(status)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        let total: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) {from}"))
            .bind(company_id)
            .bind(status)
            .bind(status)
            .fetch_one(&self.db)
            .await?;
        Ok((rows, total as u64))
    }

    // ----- Marketplace (operator-run compute nodes) -----

    async fn get_marketplace_operator(&self, id: u64) -> DbResult<MarketplaceOperator> {
        Ok(
            sqlx::query_as("SELECT * FROM marketplace_operator WHERE id = ?")
                .bind(id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn get_marketplace_operator_by_user(
        &self,
        user_id: u64,
    ) -> DbResult<MarketplaceOperator> {
        Ok(
            sqlx::query_as("SELECT * FROM marketplace_operator WHERE user_id = ?")
                .bind(user_id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn list_marketplace_operators(&self) -> DbResult<Vec<MarketplaceOperator>> {
        Ok(
            sqlx::query_as("SELECT * FROM marketplace_operator ORDER BY id")
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn insert_marketplace_operator(&self, operator: &MarketplaceOperator) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO marketplace_operator (user_id, address, mode, payout_threshold, rate, enabled) \
             VALUES (?, ?, ?, ?, ?, ?) returning id",
        )
        .bind(operator.user_id)
        .bind(&operator.address)
        .bind(operator.mode)
        .bind(operator.payout_threshold)
        .bind(operator.rate)
        .bind(operator.enabled)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn update_marketplace_operator(&self, operator: &MarketplaceOperator) -> DbResult<()> {
        sqlx::query(
            "UPDATE marketplace_operator \
             SET address = ?, mode = ?, payout_threshold = ?, rate = ?, enabled = ? \
             WHERE id = ?",
        )
        .bind(&operator.address)
        .bind(operator.mode)
        .bind(operator.payout_threshold)
        .bind(operator.rate)
        .bind(operator.enabled)
        .bind(operator.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn delete_marketplace_operator(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM marketplace_operator WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn get_marketplace_node(&self, id: u64) -> DbResult<MarketplaceNode> {
        Ok(
            sqlx::query_as("SELECT * FROM marketplace_node WHERE id = ?")
                .bind(id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn get_marketplace_node_by_tls_fingerprint(
        &self,
        fingerprint: &[u8],
    ) -> DbResult<MarketplaceNode> {
        Ok(
            sqlx::query_as("SELECT * FROM marketplace_node WHERE tls_fingerprint = ?")
                .bind(fingerprint)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn list_marketplace_nodes(&self, operator_id: u64) -> DbResult<Vec<MarketplaceNode>> {
        Ok(
            sqlx::query_as("SELECT * FROM marketplace_node WHERE operator_id = ? ORDER BY id")
                .bind(operator_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_all_marketplace_nodes(
        &self,
        status: Option<MarketplaceNodeStatus>,
    ) -> DbResult<Vec<MarketplaceNode>> {
        Ok(match status {
            Some(status) => {
                sqlx::query_as("SELECT * FROM marketplace_node WHERE status = ? ORDER BY id")
                    .bind(status)
                    .fetch_all(&self.db)
                    .await?
            }
            None => {
                sqlx::query_as("SELECT * FROM marketplace_node ORDER BY id")
                    .fetch_all(&self.db)
                    .await?
            }
        })
    }

    async fn admin_list_marketplace_nodes_paginated(
        &self,
        limit: u64,
        offset: u64,
        status: Option<MarketplaceNodeStatus>,
        operator_id: Option<u64>,
    ) -> DbResult<(Vec<MarketplaceNode>, u64)> {
        // Both filters are optional and bound the same way in both statements,
        // so the page and its count can never disagree about what was filtered.
        let where_clause = "WHERE (? IS NULL OR status = ?) AND (? IS NULL OR operator_id = ?)";
        let status_value = status.map(|s| s as u16);

        let nodes = sqlx::query_as::<_, MarketplaceNode>(&format!(
            "SELECT * FROM marketplace_node {where_clause} ORDER BY id DESC LIMIT ? OFFSET ?"
        ))
        .bind(status_value)
        .bind(status_value)
        .bind(operator_id)
        .bind(operator_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        let total: (i64,) = sqlx::query_as(&format!(
            "SELECT COUNT(*) FROM marketplace_node {where_clause}"
        ))
        .bind(status_value)
        .bind(status_value)
        .bind(operator_id)
        .bind(operator_id)
        .fetch_one(&self.db)
        .await?;

        Ok((nodes, total.0 as u64))
    }

    async fn admin_list_marketplace_operators_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<MarketplaceOperator>, u64)> {
        let operators = sqlx::query_as::<_, MarketplaceOperator>(
            "SELECT * FROM marketplace_operator ORDER BY id DESC LIMIT ? OFFSET ?",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        let total: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM marketplace_operator")
            .fetch_one(&self.db)
            .await?;

        Ok((operators, total.0 as u64))
    }

    async fn get_marketplace_node_host(&self, node_id: u64) -> DbResult<Option<VmHost>> {
        Ok(sqlx::query_as::<_, VmHost>(
            "SELECT * FROM vm_host WHERE marketplace_node_id = ? AND deleted = 0",
        )
        .bind(node_id)
        .fetch_optional(&self.db)
        .await?)
    }

    async fn get_marketplace_node_by_tunnel(
        &self,
        tunnel_id: u64,
    ) -> DbResult<Option<MarketplaceNode>> {
        Ok(
            sqlx::query_as("SELECT * FROM marketplace_node WHERE tunnel_id = ?")
                .bind(tunnel_id)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn get_marketplace_node_by_line_item(
        &self,
        line_item_id: u64,
    ) -> DbResult<MarketplaceNode> {
        Ok(
            sqlx::query_as("SELECT * FROM marketplace_node WHERE subscription_line_item_id = ?")
                .bind(line_item_id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn list_marketplace_nodes_by_line_items(
        &self,
        line_item_ids: &[u64],
    ) -> DbResult<Vec<MarketplaceNode>> {
        if line_item_ids.is_empty() {
            return Ok(vec![]);
        }
        let mut query = sqlx::QueryBuilder::new(
            "SELECT * FROM marketplace_node WHERE subscription_line_item_id IN (",
        );
        let mut separated = query.separated(", ");
        for id in line_item_ids {
            separated.push_bind(id);
        }
        query.push(")");
        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn insert_marketplace_node_health(
        &self,
        health: &MarketplaceNodeHealth,
    ) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO marketplace_node_health (node_id, passed, failure, provision_ms, memory_mb, \
             disk_write_mb, disk_read_mb, cpu, memory_bytes, disk_bytes, image) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) returning id",
        )
        .bind(health.node_id)
        .bind(health.passed)
        .bind(&health.failure)
        .bind(health.provision_ms)
        .bind(health.memory_mb)
        .bind(health.disk_write_mb)
        .bind(health.disk_read_mb)
        .bind(health.cpu)
        .bind(health.memory_bytes)
        .bind(health.disk_bytes)
        .bind(&health.image)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn list_marketplace_node_health(
        &self,
        node_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<MarketplaceNodeHealth>, i64)> {
        let rows = sqlx::query_as(
            "SELECT * FROM marketplace_node_health WHERE node_id = ? ORDER BY created DESC LIMIT ? OFFSET ?",
        )
        .bind(node_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM marketplace_node_health WHERE node_id = ?")
                .bind(node_id)
                .fetch_one(&self.db)
                .await?;
        Ok((rows, total))
    }

    async fn insert_marketplace_node(&self, node: &MarketplaceNode) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO marketplace_node (operator_id, name, tls_fingerprint, libvirt_cert, token_version, status, trust_tier, tunnel_id, last_seen, subscription_line_item_id) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) returning id",
        )
        .bind(node.operator_id)
        .bind(&node.name)
        .bind(&node.tls_fingerprint)
        .bind(&node.libvirt_cert)
        .bind(node.token_version)
        .bind(node.status)
        .bind(node.trust_tier)
        .bind(node.tunnel_id)
        .bind(node.last_seen)
        .bind(node.subscription_line_item_id)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn update_marketplace_node(&self, node: &MarketplaceNode) -> DbResult<()> {
        sqlx::query(
            "UPDATE marketplace_node \
             SET name = ?, tls_fingerprint = ?, libvirt_cert = ?, token_version = ?, status = ?, trust_tier = ?, tunnel_id = ?, subscription_line_item_id = ? \
             WHERE id = ?",
        )
        .bind(&node.name)
        .bind(&node.tls_fingerprint)
        .bind(&node.libvirt_cert)
        .bind(node.token_version)
        .bind(node.status)
        .bind(node.trust_tier)
        .bind(node.tunnel_id)
        .bind(node.subscription_line_item_id)
        .bind(node.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn touch_marketplace_node(&self, id: u64, seen: DateTime<Utc>) -> DbResult<()> {
        sqlx::query("UPDATE marketplace_node SET last_seen = ? WHERE id = ?")
            .bind(seen)
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn delete_marketplace_node(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM marketplace_node WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    // ----- Tunnels -----

    async fn get_tunnel(&self, id: u64) -> DbResult<Tunnel> {
        Ok(sqlx::query_as("SELECT * FROM tunnel WHERE id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_tunnel_by_peer_pubkey(&self, peer_pubkey: &[u8]) -> DbResult<Tunnel> {
        Ok(sqlx::query_as("SELECT * FROM tunnel WHERE peer_pubkey = ?")
            .bind(peer_pubkey)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_tunnels(&self) -> DbResult<Vec<Tunnel>> {
        Ok(sqlx::query_as("SELECT * FROM tunnel ORDER BY id")
            .fetch_all(&self.db)
            .await?)
    }

    async fn list_tunnels_for_user(&self, user_id: u64) -> DbResult<Vec<Tunnel>> {
        Ok(
            sqlx::query_as("SELECT * FROM tunnel WHERE user_id = ? ORDER BY id")
                .bind(user_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn insert_tunnel(&self, tunnel: &Tunnel) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO tunnel (kind, user_id, router_id, pool_id, name, \
             peer_pubkey, peer_endpoint, address4, address6, keepalive, enabled) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) returning id",
        )
        .bind(tunnel.kind)
        .bind(tunnel.user_id)
        .bind(tunnel.router_id)
        .bind(tunnel.pool_id)
        .bind(&tunnel.name)
        .bind(&tunnel.peer_pubkey)
        .bind(&tunnel.peer_endpoint)
        .bind(&tunnel.address4)
        .bind(&tunnel.address6)
        .bind(tunnel.keepalive)
        .bind(tunnel.enabled)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn update_tunnel(&self, tunnel: &Tunnel) -> DbResult<()> {
        sqlx::query(
            "UPDATE tunnel \
             SET kind = ?, router_id = ?, pool_id = ?, name = ?, peer_pubkey = ?, \
                 peer_endpoint = ?, address4 = ?, address6 = ?, keepalive = ?, enabled = ? \
             WHERE id = ?",
        )
        .bind(tunnel.kind)
        .bind(tunnel.router_id)
        .bind(tunnel.pool_id)
        .bind(&tunnel.name)
        .bind(&tunnel.peer_pubkey)
        .bind(&tunnel.peer_endpoint)
        .bind(&tunnel.address4)
        .bind(&tunnel.address6)
        .bind(tunnel.keepalive)
        .bind(tunnel.enabled)
        .bind(tunnel.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn delete_tunnel(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM tunnel WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    // ----- Tunnel pools -----

    async fn get_tunnel_pool(&self, id: u64) -> DbResult<TunnelPool> {
        Ok(sqlx::query_as("SELECT * FROM tunnel_pool WHERE id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_tunnel_pools(&self, region_id: Option<u64>) -> DbResult<Vec<TunnelPool>> {
        Ok(sqlx::query_as(
            "SELECT * FROM tunnel_pool WHERE (? IS NULL OR region_id = ?) ORDER BY id",
        )
        .bind(region_id)
        .bind(region_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_tunnels_in_pool(&self, pool_id: u64) -> DbResult<Vec<Tunnel>> {
        Ok(
            sqlx::query_as("SELECT * FROM tunnel WHERE pool_id = ? ORDER BY id")
                .bind(pool_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn admin_list_tunnel_pools_paginated(
        &self,
        limit: u64,
        offset: u64,
        region_id: Option<u64>,
    ) -> DbResult<(Vec<TunnelPool>, u64)> {
        let pools = sqlx::query_as::<_, TunnelPool>(
            "SELECT * FROM tunnel_pool WHERE (? IS NULL OR region_id = ?) \
             ORDER BY id DESC LIMIT ? OFFSET ?",
        )
        .bind(region_id)
        .bind(region_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        let total: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM tunnel_pool WHERE (? IS NULL OR region_id = ?)")
                .bind(region_id)
                .bind(region_id)
                .fetch_one(&self.db)
                .await?;

        Ok((pools, total.0 as u64))
    }

    async fn insert_tunnel_pool(&self, pool: &TunnelPool) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO tunnel_pool (router_id, region_id, name, listen_addr, \
             listen_port, private_key, public_key, cidr4, cidr6, keepalive, mtu, enabled) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) returning id",
        )
        .bind(pool.router_id)
        .bind(pool.region_id)
        .bind(&pool.name)
        .bind(&pool.listen_addr)
        .bind(pool.listen_port)
        .bind(&pool.private_key)
        .bind(&pool.public_key)
        .bind(&pool.cidr4)
        .bind(&pool.cidr6)
        .bind(pool.keepalive)
        .bind(pool.mtu)
        .bind(pool.enabled)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn bump_tunnel_pool_generation(&self, id: u64) -> DbResult<u64> {
        // Incremented in the database rather than read, added and written back,
        // so two changes landing together cannot settle on the same number and
        // leave a route server believing it is current.
        sqlx::query("UPDATE tunnel_pool SET generation = generation + 1 WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(
            sqlx::query_as::<_, (u64,)>("SELECT generation FROM tunnel_pool WHERE id = ?")
                .bind(id)
                .fetch_one(&self.db)
                .await?
                .0,
        )
    }

    async fn update_tunnel_pool(&self, pool: &TunnelPool) -> DbResult<()> {
        // The same invariant from the other side: a pool already terminating a
        // service cannot have its block edited away from its siblings'.
        let mismatch: Option<u64> = sqlx::query_as::<_, (u64,)>(
            "SELECT other.id FROM vpn_service_pool mine \
             JOIN vpn_service_pool sib ON sib.vpn_service_id = mine.vpn_service_id \
             JOIN tunnel_pool other ON other.id = sib.tunnel_pool_id \
             WHERE mine.tunnel_pool_id = ? AND other.id <> ? \
             AND (NOT (other.cidr4 <=> ?) OR NOT (other.cidr6 <=> ?)) LIMIT 1",
        )
        .bind(pool.id)
        .bind(pool.id)
        .bind(&pool.cidr4)
        .bind(&pool.cidr6)
        .fetch_optional(&self.db)
        .await?
        .map(|r| r.0);
        if let Some(other_id) = mismatch {
            return Err(DbError::Other(anyhow!(
                "Tunnel pool {} terminates a VPN service, so its block must stay the same as \
                 pool {}'s: a device holds one address in every region",
                pool.id,
                other_id
            )));
        }
        sqlx::query(
            "UPDATE tunnel_pool \
             SET region_id = ?, name = ?, listen_addr = ?, listen_port = ?, \
                 private_key = ?, public_key = ?, cidr4 = ?, cidr6 = ?, keepalive = ?, \
                 mtu = ?, enabled = ? \
             WHERE id = ?",
        )
        .bind(pool.region_id)
        .bind(&pool.name)
        .bind(&pool.listen_addr)
        .bind(pool.listen_port)
        .bind(&pool.private_key)
        .bind(&pool.public_key)
        .bind(&pool.cidr4)
        .bind(&pool.cidr6)
        .bind(pool.keepalive)
        .bind(pool.mtu)
        .bind(pool.enabled)
        .bind(pool.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn delete_tunnel_pool(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM tunnel_pool WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    // ----- VM add-ons -----

    async fn list_vm_addon_prices(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<VmAddonPrice>, u64)> {
        let rows = sqlx::query_as("SELECT * FROM vm_addon_price ORDER BY id DESC LIMIT ? OFFSET ?")
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db)
            .await?;
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vm_addon_price")
            .fetch_one(&self.db)
            .await?;
        Ok((rows, total as u64))
    }

    async fn get_vm_addon_price(&self, id: u64) -> DbResult<VmAddonPrice> {
        Ok(sqlx::query_as("SELECT * FROM vm_addon_price WHERE id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_vm_addon_price_for_region(
        &self,
        region_id: u64,
        kind: VmAddonKind,
    ) -> DbResult<Option<VmAddonPrice>> {
        Ok(
            sqlx::query_as("SELECT * FROM vm_addon_price WHERE region_id = ? AND kind = ?")
                .bind(region_id)
                .bind(kind)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn insert_vm_addon_price(&self, price: &VmAddonPrice) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO vm_addon_price (region_id, kind, currency, monthly_amount, max_quantity, enabled) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(price.region_id)
        .bind(price.kind)
        .bind(&price.currency)
        .bind(price.monthly_amount)
        .bind(price.max_quantity)
        .bind(price.enabled)
        .execute(&self.db)
        .await?;
        Ok(res.last_insert_id())
    }

    async fn update_vm_addon_price(&self, price: &VmAddonPrice) -> DbResult<()> {
        sqlx::query(
            "UPDATE vm_addon_price SET currency = ?, monthly_amount = ?, max_quantity = ?, enabled = ? \
             WHERE id = ?",
        )
        .bind(&price.currency)
        .bind(price.monthly_amount)
        .bind(price.max_quantity)
        .bind(price.enabled)
        .bind(price.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn delete_vm_addon_price(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM vm_addon_price WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn list_vm_addons(&self, vm_id: u64) -> DbResult<Vec<VmAddon>> {
        Ok(
            sqlx::query_as("SELECT * FROM vm_addon WHERE vm_id = ? ORDER BY kind")
                .bind(vm_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn get_vm_addon_by_line_item(&self, line_item_id: u64) -> DbResult<Option<VmAddon>> {
        Ok(
            sqlx::query_as("SELECT * FROM vm_addon WHERE subscription_line_item_id = ?")
                .bind(line_item_id)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn set_vm_addon(
        &self,
        vm_id: u64,
        kind: VmAddonKind,
        quantity: u32,
        amount: u64,
        name: &str,
    ) -> DbResult<VmAddon> {
        let mut tx = self.db.begin().await?;
        let (parent_id, subscription_id): (u64, u64) = sqlx::query_as(
            "SELECT li.id, li.subscription_id FROM vm v \
             JOIN subscription_line_item li ON li.id = v.subscription_line_item_id \
             WHERE v.id = ? FOR UPDATE",
        )
        .bind(vm_id)
        .fetch_one(&mut *tx)
        .await?;
        let existing: Option<VmAddon> =
            sqlx::query_as("SELECT * FROM vm_addon WHERE vm_id = ? AND kind = ? FOR UPDATE")
                .bind(vm_id)
                .bind(kind)
                .fetch_optional(&mut *tx)
                .await?;
        let deactivated_at = (quantity == 0).then(Utc::now);
        let line_item_id = match &existing {
            Some(a) => {
                sqlx::query(
                    "UPDATE subscription_line_item SET name = ?, amount = ?, deactivated_at = ? WHERE id = ?",
                )
                .bind(name)
                .bind(amount)
                .bind(deactivated_at)
                .bind(a.subscription_line_item_id)
                .execute(&mut *tx)
                .await?;
                sqlx::query("UPDATE vm_addon SET quantity = ? WHERE id = ?")
                    .bind(quantity)
                    .bind(a.id)
                    .execute(&mut *tx)
                    .await?;
                a.subscription_line_item_id
            }
            None => {
                let li = sqlx::query(
                    "INSERT INTO subscription_line_item (subscription_id, subscription_type, name, amount, setup_amount, deactivated_at, parent_line_item_id) \
                     VALUES (?, ?, ?, ?, 0, ?, ?)",
                )
                .bind(subscription_id)
                .bind(LineItemType::VmAddon)
                .bind(name)
                .bind(amount)
                .bind(deactivated_at)
                .bind(parent_id)
                .execute(&mut *tx)
                .await?
                .last_insert_id();
                sqlx::query(
                    "INSERT INTO vm_addon (vm_id, kind, quantity, subscription_line_item_id) VALUES (?, ?, ?, ?)",
                )
                .bind(vm_id)
                .bind(kind)
                .bind(quantity)
                .bind(li)
                .execute(&mut *tx)
                .await?;
                li
            }
        };
        let addon = sqlx::query_as("SELECT * FROM vm_addon WHERE subscription_line_item_id = ?")
            .bind(line_item_id)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(addon)
    }

    // ----- VPN -----

    async fn get_vpn_service(&self, id: u64) -> DbResult<VpnService> {
        Ok(sqlx::query_as("SELECT * FROM vpn_service WHERE id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_vpn_services(&self, enabled_only: bool) -> DbResult<Vec<VpnService>> {
        let sql = if enabled_only {
            "SELECT * FROM vpn_service WHERE enabled = 1 ORDER BY id"
        } else {
            "SELECT * FROM vpn_service ORDER BY id"
        };
        Ok(sqlx::query_as(sql).fetch_all(&self.db).await?)
    }

    async fn insert_vpn_service(&self, service: &VpnService) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO vpn_service (name, company_id, amount, currency, interval_amount, \
             interval_type, setup_amount, dns, default_device_limit, enabled) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) returning id",
        )
        .bind(&service.name)
        .bind(service.company_id)
        .bind(service.amount)
        .bind(&service.currency)
        .bind(service.interval_amount)
        .bind(service.interval_type)
        .bind(service.setup_amount)
        .bind(&service.dns)
        .bind(service.default_device_limit)
        .bind(service.enabled)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn update_vpn_service(&self, service: &VpnService) -> DbResult<()> {
        sqlx::query(
            "UPDATE vpn_service SET name = ?, amount = ?, currency = ?, \
             interval_amount = ?, interval_type = ?, setup_amount = ?, \
             dns = ?, default_device_limit = ?, enabled = ? WHERE id = ?",
        )
        .bind(&service.name)
        .bind(service.amount)
        .bind(&service.currency)
        .bind(service.interval_amount)
        .bind(service.interval_type)
        .bind(service.setup_amount)
        .bind(&service.dns)
        .bind(service.default_device_limit)
        .bind(service.enabled)
        .bind(service.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn delete_vpn_service(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM vpn_service WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn get_vpn_service_for_pool(&self, tunnel_pool_id: u64) -> DbResult<Option<VpnService>> {
        Ok(sqlx::query_as(
            "SELECT s.* FROM vpn_service s \
             JOIN vpn_service_pool p ON p.vpn_service_id = s.id \
             WHERE p.tunnel_pool_id = ?",
        )
        .bind(tunnel_pool_id)
        .fetch_optional(&self.db)
        .await?)
    }

    async fn list_vpn_service_pools(&self, vpn_service_id: u64) -> DbResult<Vec<TunnelPool>> {
        Ok(sqlx::query_as(
            "SELECT tp.* FROM tunnel_pool tp \
             JOIN vpn_service_pool p ON p.tunnel_pool_id = tp.id \
             WHERE p.vpn_service_id = ? ORDER BY tp.id",
        )
        .bind(vpn_service_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn link_vpn_service_pool(
        &self,
        vpn_service_id: u64,
        tunnel_pool_id: u64,
    ) -> DbResult<()> {
        // Repointing an interface at another service is an update, not a second
        // row: `tunnel_pool_id` is the primary key precisely so it cannot carry
        // two peer sets.
        // Every interface on a service shares one block, because a device holds
        // one address in every region. A pool carrying a different block would
        // route a subset of the devices and black-hole the rest.
        let mismatch: Option<(u64, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT other.id, other.cidr4, other.cidr6 FROM tunnel_pool other \
             JOIN vpn_service_pool link ON link.tunnel_pool_id = other.id \
             JOIN tunnel_pool me ON me.id = ? \
             WHERE link.vpn_service_id = ? AND other.id <> me.id \
             AND (NOT (other.cidr4 <=> me.cidr4) OR NOT (other.cidr6 <=> me.cidr6)) LIMIT 1",
        )
        .bind(tunnel_pool_id)
        .bind(vpn_service_id)
        .fetch_optional(&self.db)
        .await?;
        if let Some((other_id, c4, c6)) = mismatch {
            return Err(DbError::Other(anyhow!(
                "Tunnel pool {tunnel_pool_id} cannot terminate VPN service {vpn_service_id}: \
                 pool {other_id} on it carries {c4:?}/{c6:?}, and every interface on a service \
                 must share one block so a device keeps one address in every region"
            )));
        }
        // Linking an interface and giving it the service's devices is one
        // operation. A link without the peers is a region a customer can select
        // and cannot reach, with nothing to indicate why.
        let mut tx = self.db.begin().await?;
        sqlx::query(
            "INSERT INTO vpn_service_pool (vpn_service_id, tunnel_pool_id) VALUES (?, ?) \
             ON DUPLICATE KEY UPDATE vpn_service_id = VALUES(vpn_service_id)",
        )
        .bind(vpn_service_id)
        .bind(tunnel_pool_id)
        .execute(&mut *tx)
        .await?;

        let router_id: (u64,) = sqlx::query_as("SELECT router_id FROM tunnel_pool WHERE id = ?")
            .bind(tunnel_pool_id)
            .fetch_one(&mut *tx)
            .await?;

        // Every existing device gains a peer here, copied from one it already
        // has: same key, same addresses, because that identity working in every
        // region is the product. `LIMIT 1` per device because its rows are
        // identical by construction.
        let devices: Vec<(u64, Vec<u8>, Option<String>, Option<String>, String)> = sqlx::query_as(
            "SELECT d.id, t.peer_pubkey, t.address4, t.address6, t.name FROM vpn_device d \
                 JOIN vpn_subscription vs ON vs.id = d.vpn_subscription_id \
                 JOIN vpn_device_tunnel dt ON dt.vpn_device_id = d.id \
                 JOIN tunnel t ON t.id = dt.tunnel_id \
                 WHERE vs.vpn_service_id = ? \
                 GROUP BY d.id",
        )
        .bind(vpn_service_id)
        .fetch_all(&mut *tx)
        .await?;

        for (device_id, peer_pubkey, address4, address6, name) in devices {
            let tunnel_id: u64 = sqlx::query(
                "INSERT INTO tunnel (kind, user_id, router_id, pool_id, name, peer_pubkey, \
                 address4, address6, enabled) \
                 SELECT ?, vs.user_id, ?, ?, ?, ?, ?, ?, 1 FROM vpn_device d \
                 JOIN vpn_subscription vs ON vs.id = d.vpn_subscription_id WHERE d.id = ?",
            )
            .bind(RouterTunnelKind::Wireguard)
            .bind(router_id.0)
            .bind(tunnel_pool_id)
            .bind(&name)
            .bind(&peer_pubkey)
            .bind(&address4)
            .bind(&address6)
            .bind(device_id)
            .execute(&mut *tx)
            .await?
            .last_insert_id();

            sqlx::query("INSERT INTO vpn_device_tunnel (vpn_device_id, tunnel_id) VALUES (?, ?)")
                .bind(device_id)
                .bind(tunnel_id)
                .execute(&mut *tx)
                .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    async fn unlink_vpn_service_pool(&self, tunnel_pool_id: u64) -> DbResult<()> {
        // Withdrawing a region takes its peers with it. Leaving them would mean
        // rows still claiming an interface that no longer terminates the
        // service, which the planner would then configure -- an unlinked region
        // that keeps working.
        //
        // The devices keep every other region and their addresses: what is
        // withdrawn is one interface, not the customer's identity.
        let mut tx = self.db.begin().await?;
        let tunnel_ids: Vec<(u64,)> = sqlx::query_as(
            "SELECT dt.tunnel_id FROM vpn_device_tunnel dt \
             JOIN tunnel t ON t.id = dt.tunnel_id WHERE t.pool_id = ?",
        )
        .bind(tunnel_pool_id)
        .fetch_all(&mut *tx)
        .await?;
        for (tunnel_id,) in tunnel_ids {
            sqlx::query("DELETE FROM vpn_device_tunnel WHERE tunnel_id = ?")
                .bind(tunnel_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM tunnel WHERE id = ?")
                .bind(tunnel_id)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("DELETE FROM vpn_service_pool WHERE tunnel_pool_id = ?")
            .bind(tunnel_pool_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn admin_list_vpn_subscriptions_filtered(
        &self,
        limit: u64,
        offset: u64,
        user_id: Option<u64>,
        vpn_service_id: Option<u64>,
    ) -> DbResult<(Vec<VpnSubscription>, u64)> {
        let mut query = FilteredQuery::new("vpn_subscription");
        if let Some(user_id) = user_id {
            query.eq("user_id", user_id);
        }
        if let Some(vpn_service_id) = vpn_service_id {
            query.eq("vpn_service_id", vpn_service_id);
        }
        query.fetch(&self.db, "id DESC", limit, offset).await
    }

    async fn get_vpn_subscription(&self, id: u64) -> DbResult<VpnSubscription> {
        Ok(
            sqlx::query_as("SELECT * FROM vpn_subscription WHERE id = ?")
                .bind(id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn get_vpn_subscription_for_user(
        &self,
        user_id: u64,
    ) -> DbResult<Option<VpnSubscription>> {
        Ok(
            sqlx::query_as("SELECT * FROM vpn_subscription WHERE user_id = ?")
                .bind(user_id)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn get_vpn_subscription_by_line_item(
        &self,
        subscription_line_item_id: u64,
    ) -> DbResult<Option<VpnSubscription>> {
        Ok(
            sqlx::query_as("SELECT * FROM vpn_subscription WHERE subscription_line_item_id = ?")
                .bind(subscription_line_item_id)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn insert_vpn_subscription(&self, sub: &VpnSubscription) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO vpn_subscription (vpn_service_id, user_id, \
             subscription_line_item_id) VALUES (?, ?, ?) returning id",
        )
        .bind(sub.vpn_service_id)
        .bind(sub.user_id)
        .bind(sub.subscription_line_item_id)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn update_vpn_subscription(&self, sub: &VpnSubscription) -> DbResult<()> {
        sqlx::query("UPDATE vpn_subscription SET subscription_line_item_id = ? WHERE id = ?")
            .bind(sub.subscription_line_item_id)
            .bind(sub.id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn get_vpn_device(&self, id: u64) -> DbResult<VpnDevice> {
        Ok(sqlx::query_as("SELECT * FROM vpn_device WHERE id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_vpn_device_by_pubkey(&self, peer_pubkey: &[u8]) -> DbResult<Option<VpnDevice>> {
        Ok(sqlx::query_as(
            "SELECT d.* FROM vpn_device d \
             JOIN vpn_device_tunnel dt ON dt.vpn_device_id = d.id \
             JOIN tunnel t ON t.id = dt.tunnel_id WHERE t.peer_pubkey = ? LIMIT 1",
        )
        .bind(peer_pubkey)
        .fetch_optional(&self.db)
        .await?)
    }

    async fn list_vpn_devices(&self, vpn_subscription_id: u64) -> DbResult<Vec<VpnDevice>> {
        Ok(
            sqlx::query_as("SELECT * FROM vpn_device WHERE vpn_subscription_id = ? ORDER BY slot")
                .bind(vpn_subscription_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn list_vpn_tunnels_in_service(&self, vpn_service_id: u64) -> DbResult<Vec<Tunnel>> {
        Ok(sqlx::query_as(
            "SELECT t.* FROM tunnel t \
             JOIN vpn_device_tunnel dt ON dt.tunnel_id = t.id \
             JOIN vpn_device d ON d.id = dt.vpn_device_id \
             JOIN vpn_subscription vs ON vs.id = d.vpn_subscription_id \
             WHERE vs.vpn_service_id = ? ORDER BY t.id",
        )
        .bind(vpn_service_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_vpn_device_tunnels(&self, vpn_device_id: u64) -> DbResult<Vec<Tunnel>> {
        Ok(sqlx::query_as(
            "SELECT t.* FROM tunnel t \
             JOIN vpn_device_tunnel dt ON dt.tunnel_id = t.id \
             WHERE dt.vpn_device_id = ? ORDER BY t.id",
        )
        .bind(vpn_device_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_active_vpn_tunnels_in_pool(&self, tunnel_pool_id: u64) -> DbResult<Vec<Tunnel>> {
        // `t.pool_id` selects this interface's own rows; the billing join is
        // what applies suspension. An unpaid, deactivated or expired plan simply
        // stops matching, so its peers leave the next reconcile's set without
        // any code path having had to disable them.
        Ok(sqlx::query_as(
            "SELECT t.* FROM tunnel t \
             JOIN vpn_device_tunnel dt ON dt.tunnel_id = t.id \
             JOIN vpn_device d ON d.id = dt.vpn_device_id \
             JOIN vpn_subscription vs ON vs.id = d.vpn_subscription_id \
             JOIN subscription_line_item sli ON sli.id = vs.subscription_line_item_id \
             JOIN subscription s ON s.id = sli.subscription_id \
             WHERE t.pool_id = ? AND t.enabled = 1 \
             AND s.is_active = 1 AND s.is_setup = 1 \
             AND (s.expires IS NULL OR s.expires > NOW()) \
             ORDER BY t.id",
        )
        .bind(tunnel_pool_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_tunnel_routes(&self, tunnel_ids: &[u64]) -> DbResult<Vec<TunnelRoute>> {
        if tunnel_ids.is_empty() {
            return Ok(vec![]);
        }
        // Batched on purpose: this runs for every peer on a pool, and a query
        // per peer is what made the old guest lookup a storm.
        let ids = tunnel_ids
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        Ok(sqlx::query_as(&format!(
            "SELECT * FROM tunnel_route WHERE tunnel_id IN ({ids}) ORDER BY tunnel_id, prefix"
        ))
        .fetch_all(&self.db)
        .await?)
    }

    async fn replace_tunnel_routes(&self, tunnel_id: u64, prefixes: &[String]) -> DbResult<()> {
        let mut tx = self.db.begin().await?;
        sqlx::query("DELETE FROM tunnel_route WHERE tunnel_id = ?")
            .bind(tunnel_id)
            .execute(&mut *tx)
            .await?;
        for prefix in prefixes {
            sqlx::query("INSERT INTO tunnel_route (tunnel_id, prefix) VALUES (?, ?)")
                .bind(tunnel_id)
                .bind(prefix)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn insert_vpn_device_with_peers(
        &self,
        device: &VpnDevice,
        peer: &VpnPeerTemplate,
    ) -> DbResult<u64> {
        let mut tx = self.db.begin().await?;

        let device_id: u64 = sqlx::query(
            "INSERT INTO vpn_device (vpn_subscription_id, slot, name) VALUES (?, ?, ?)",
        )
        .bind(device.vpn_subscription_id)
        .bind(device.slot)
        .bind(&device.name)
        .execute(&mut *tx)
        .await?
        .last_insert_id();

        // Every interface the plan's service terminates gets a peer, all
        // carrying the same key and addresses. Read inside the transaction so a
        // region linked concurrently is either in this device's set or not,
        // rather than half of it.
        let pools: Vec<(u64, u64)> = sqlx::query_as(
            "SELECT tp.id, tp.router_id FROM tunnel_pool tp \
             JOIN vpn_service_pool vsp ON vsp.tunnel_pool_id = tp.id \
             JOIN vpn_subscription vs ON vs.vpn_service_id = vsp.vpn_service_id \
             WHERE vs.id = ? ORDER BY tp.id",
        )
        .bind(device.vpn_subscription_id)
        .fetch_all(&mut *tx)
        .await?;

        for (pool_id, router_id) in pools {
            let tunnel_id: u64 = sqlx::query(
                "INSERT INTO tunnel (kind, user_id, router_id, pool_id, name, peer_pubkey, \
                 address4, address6, enabled) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)",
            )
            .bind(RouterTunnelKind::Wireguard)
            .bind(peer.user_id)
            .bind(router_id)
            .bind(pool_id)
            .bind(&peer.name)
            .bind(&peer.peer_pubkey)
            .bind(&peer.address4)
            .bind(&peer.address6)
            .execute(&mut *tx)
            .await?
            .last_insert_id();

            sqlx::query("INSERT INTO vpn_device_tunnel (vpn_device_id, tunnel_id) VALUES (?, ?)")
                .bind(device_id)
                .bind(tunnel_id)
                .execute(&mut *tx)
                .await?;
        }

        tx.commit().await?;
        Ok(device_id)
    }

    async fn update_vpn_device(&self, device: &VpnDevice) -> DbResult<()> {
        sqlx::query("UPDATE vpn_device SET name = ? WHERE id = ?")
            .bind(&device.name)
            .bind(device.id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn delete_vpn_subscription(&self, id: u64) -> DbResult<()> {
        // Ordered by the FKs, which are RESTRICT in both directions: the
        // devices hold the plan, and each device holds the tunnel that is the
        // only record of the customer's key. Read the tunnel ids first, drop
        // the devices, then the tunnels, then the plan. `vpn_device_tunnel`
        // cascades off `vpn_device` and `tunnel_route` off `tunnel`.
        let mut tx = self.db.begin().await?;
        let tunnel_ids: Vec<(u64,)> = sqlx::query_as(
            "SELECT dt.tunnel_id FROM vpn_device_tunnel dt \
             JOIN vpn_device d ON d.id = dt.vpn_device_id \
             WHERE d.vpn_subscription_id = ?",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM vpn_device WHERE vpn_subscription_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for (tunnel_id,) in tunnel_ids {
            sqlx::query("DELETE FROM tunnel WHERE id = ?")
                .bind(tunnel_id)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("DELETE FROM vpn_subscription WHERE id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_vpn_device(&self, id: u64) -> DbResult<()> {
        // The peers go with the device. Only these rows know which tunnels
        // belong to the customer -- every query reaches one through the other --
        // so deleting the device alone would leave tunnels no query can see,
        // still holding a public key and still configured on a route server.
        //
        // Ordered: the link rows cascade off `vpn_device`, but
        // `vpn_device_tunnel.tunnel_id` is RESTRICT, so the tunnel ids have to
        // be read before the device goes and deleted after. `tunnel_route`
        // cascades off `tunnel` and needs no help.
        let mut tx = self.db.begin().await?;
        let tunnel_ids: Vec<(u64,)> =
            sqlx::query_as("SELECT tunnel_id FROM vpn_device_tunnel WHERE vpn_device_id = ?")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        sqlx::query("DELETE FROM vpn_device WHERE id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for (tunnel_id,) in tunnel_ids {
            sqlx::query("DELETE FROM tunnel WHERE id = ?")
                .bind(tunnel_id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    // ----- App catalog -----

    async fn list_apps(&self, enabled_only: bool) -> DbResult<Vec<App>> {
        let sql = if enabled_only {
            "SELECT * FROM app WHERE enabled = 1 ORDER BY display_name"
        } else {
            "SELECT * FROM app ORDER BY display_name"
        };
        Ok(sqlx::query_as(sql).fetch_all(&self.db).await?)
    }

    async fn admin_list_apps_filtered(
        &self,
        limit: u64,
        offset: u64,
        enabled: Option<bool>,
        search: Option<&str>,
    ) -> DbResult<(Vec<App>, u64)> {
        let mut query = FilteredQuery::new("app");
        if let Some(enabled) = enabled {
            query.eq("enabled", enabled);
        }
        if let Some(term) = search.map(str::trim).filter(|s| !s.is_empty()) {
            query.search(&["name", "display_name", "description"], term);
        }
        query.fetch(&self.db, "id DESC", limit, offset).await
    }

    async fn get_app(&self, id: u64) -> DbResult<App> {
        Ok(sqlx::query_as("SELECT * FROM app WHERE id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_app_by_name(&self, name: &str) -> DbResult<App> {
        Ok(sqlx::query_as("SELECT * FROM app WHERE name = ?")
            .bind(name)
            .fetch_one(&self.db)
            .await?)
    }

    async fn insert_app(&self, app: &App) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO app (name, display_name, description, icon, repo_url, category, \
             seo_title, seo_description, category_translations, compose, amount, \
             currency, interval_amount, interval_type, setup_amount, enabled, cpu_milli, \
             memory_bytes, storage_bytes) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) returning id",
        )
        .bind(&app.name)
        .bind(&app.display_name)
        .bind(&app.description)
        .bind(&app.icon)
        .bind(&app.repo_url)
        .bind(&app.category)
        .bind(&app.seo_title)
        .bind(&app.seo_description)
        .bind(&app.category_translations)
        .bind(&app.compose)
        .bind(app.amount)
        .bind(&app.currency)
        .bind(app.interval_amount)
        .bind(app.interval_type)
        .bind(app.setup_amount)
        .bind(app.enabled)
        .bind(app.cpu_milli)
        .bind(app.memory_bytes)
        .bind(app.storage_bytes)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn update_app(&self, app: &App) -> DbResult<()> {
        sqlx::query(
            "UPDATE app SET name = ?, display_name = ?, description = ?, icon = ?, repo_url = ?, \
             category = ?, seo_title = ?, seo_description = ?, category_translations = ?, \
             compose = ?, amount = ?, currency = ?, interval_amount = ?, interval_type = ?, \
             setup_amount = ?, enabled = ?, cpu_milli = ?, memory_bytes = ?, storage_bytes = ? \
             WHERE id = ?",
        )
        .bind(&app.name)
        .bind(&app.display_name)
        .bind(&app.description)
        .bind(&app.icon)
        .bind(&app.repo_url)
        .bind(&app.category)
        .bind(&app.seo_title)
        .bind(&app.seo_description)
        .bind(&app.category_translations)
        .bind(&app.compose)
        .bind(app.amount)
        .bind(&app.currency)
        .bind(app.interval_amount)
        .bind(app.interval_type)
        .bind(app.setup_amount)
        .bind(app.enabled)
        .bind(app.cpu_milli)
        .bind(app.memory_bytes)
        .bind(app.storage_bytes)
        .bind(app.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn delete_app(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM app WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    // ----- App tags -----

    async fn list_app_tags(&self) -> DbResult<Vec<AppTag>> {
        Ok(sqlx::query_as("SELECT * FROM app_tag ORDER BY slug")
            .fetch_all(&self.db)
            .await?)
    }

    async fn list_app_tags_with_counts(&self) -> DbResult<Vec<(AppTag, u64)>> {
        // LEFT JOIN so a tag with no enabled apps still appears with a count of
        // zero — a facet bar needs to know the tag exists before it can decide
        // to hide it. The `enabled` test lives in the JOIN condition, not a
        // WHERE clause, which would turn the outer join back into an inner one.
        let rows = sqlx::query(
            "SELECT t.id, t.slug, t.display_name, t.description, t.created, \
             COUNT(a.id) AS app_count \
             FROM app_tag t \
             LEFT JOIN app_tag_assignment asg ON asg.tag_id = t.id \
             LEFT JOIN app a ON a.id = asg.app_id AND a.enabled = 1 \
             GROUP BY t.id, t.slug, t.display_name, t.description, t.created \
             ORDER BY t.slug",
        )
        .fetch_all(&self.db)
        .await?;

        rows.into_iter()
            .map(|r| {
                Ok((
                    AppTag {
                        id: r.try_get("id")?,
                        slug: r.try_get("slug")?,
                        display_name: r.try_get("display_name")?,
                        description: r.try_get("description")?,
                        created: r.try_get("created")?,
                    },
                    r.try_get::<i64, _>("app_count")? as u64,
                ))
            })
            .collect()
    }

    async fn get_app_tag(&self, id: u64) -> DbResult<AppTag> {
        Ok(sqlx::query_as("SELECT * FROM app_tag WHERE id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_app_tag_by_slug(&self, slug: &str) -> DbResult<AppTag> {
        Ok(sqlx::query_as("SELECT * FROM app_tag WHERE slug = ?")
            .bind(slug)
            .fetch_one(&self.db)
            .await?)
    }

    async fn insert_app_tag(&self, tag: &AppTag) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO app_tag (slug, display_name, description) \
             VALUES (?, ?, ?) returning id",
        )
        .bind(&tag.slug)
        .bind(&tag.display_name)
        .bind(&tag.description)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn update_app_tag(&self, tag: &AppTag) -> DbResult<()> {
        sqlx::query("UPDATE app_tag SET slug = ?, display_name = ?, description = ? WHERE id = ?")
            .bind(&tag.slug)
            .bind(&tag.display_name)
            .bind(&tag.description)
            .bind(tag.id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn delete_app_tag(&self, id: u64) -> DbResult<u64> {
        // Count and delete in one transaction: the count is reported back to
        // the admin as "this untagged N apps", so it has to describe the same
        // rows the cascade actually removed.
        let mut tx = self.db.begin().await?;
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM app_tag_assignment WHERE tag_id = ?")
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        sqlx::query("DELETE FROM app_tag WHERE id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(count as u64)
    }

    async fn list_app_tag_assignments(&self, app_ids: &[u64]) -> DbResult<Vec<(u64, AppTag)>> {
        // `IN ()` is a syntax error in MySQL, and an empty set has no rows
        // anyway — return before building the query rather than after.
        if app_ids.is_empty() {
            return Ok(vec![]);
        }
        let mut query = QueryBuilder::new(
            "SELECT asg.app_id, t.id, t.slug, t.display_name, t.description, t.created \
             FROM app_tag_assignment asg \
             JOIN app_tag t ON t.id = asg.tag_id \
             WHERE asg.app_id IN (",
        );
        let mut sep = query.separated(", ");
        for id in app_ids {
            sep.push_bind(*id);
        }
        query.push(") ORDER BY asg.app_id, t.slug");

        let rows = query.build().fetch_all(&self.db).await?;
        rows.into_iter()
            .map(|r| {
                Ok((
                    r.try_get("app_id")?,
                    AppTag {
                        id: r.try_get("id")?,
                        slug: r.try_get("slug")?,
                        display_name: r.try_get("display_name")?,
                        description: r.try_get("description")?,
                        created: r.try_get("created")?,
                    },
                ))
            })
            .collect()
    }

    async fn set_app_tags(&self, app_id: u64, tag_ids: &[u64]) -> DbResult<()> {
        let mut tx = self.db.begin().await?;
        // Delete-then-insert rather than diffing: the whole operation is one
        // transaction, so an observer never sees the intermediate empty set,
        // and `created` on a re-sent tag resetting is not information anyone
        // reads. Deleting everything *not* in the new set would need the same
        // empty-slice special case as the insert for no benefit.
        sqlx::query("DELETE FROM app_tag_assignment WHERE app_id = ?")
            .bind(app_id)
            .execute(&mut *tx)
            .await?;
        if !tag_ids.is_empty() {
            let mut query = QueryBuilder::new("INSERT INTO app_tag_assignment (app_id, tag_id) ");
            query.push_values(tag_ids, |mut b, tag_id| {
                b.push_bind(app_id).push_bind(*tag_id);
            });
            query.build().execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    // ----- App clusters -----

    async fn list_app_clusters(&self, enabled_only: bool) -> DbResult<Vec<AppCluster>> {
        let sql = if enabled_only {
            "SELECT * FROM app_cluster WHERE enabled = 1 ORDER BY name"
        } else {
            "SELECT * FROM app_cluster ORDER BY name"
        };
        Ok(sqlx::query_as(sql).fetch_all(&self.db).await?)
    }

    async fn admin_list_app_clusters_filtered(
        &self,
        limit: u64,
        offset: u64,
        enabled: Option<bool>,
        region_id: Option<u64>,
        search: Option<&str>,
    ) -> DbResult<(Vec<AppCluster>, u64)> {
        let mut query = FilteredQuery::new("app_cluster");
        if let Some(enabled) = enabled {
            query.eq("enabled", enabled);
        }
        if let Some(region_id) = region_id {
            query.eq("region_id", region_id);
        }
        if let Some(term) = search.map(str::trim).filter(|s| !s.is_empty()) {
            query.search(&["name", "ingress_domain"], term);
        }
        query.fetch(&self.db, "id DESC", limit, offset).await
    }

    async fn get_app_cluster(&self, id: u64) -> DbResult<AppCluster> {
        Ok(sqlx::query_as("SELECT * FROM app_cluster WHERE id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn insert_app_cluster(&self, cluster: &AppCluster) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO app_cluster (name, region_id, ingress_domain, enabled, \
             capacity_cpu_milli, capacity_memory_bytes, capacity_storage_bytes, \
             dns_server_id, dns_zone_id) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) returning id",
        )
        .bind(&cluster.name)
        .bind(cluster.region_id)
        .bind(&cluster.ingress_domain)
        .bind(cluster.enabled)
        .bind(cluster.capacity_cpu_milli)
        .bind(cluster.capacity_memory_bytes)
        .bind(cluster.capacity_storage_bytes)
        .bind(cluster.dns_server_id)
        .bind(&cluster.dns_zone_id)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn update_app_cluster(&self, cluster: &AppCluster) -> DbResult<()> {
        sqlx::query(
            "UPDATE app_cluster SET name = ?, region_id = ?, ingress_domain = ?, enabled = ?, \
             capacity_cpu_milli = ?, capacity_memory_bytes = ?, capacity_storage_bytes = ?, \
             dns_server_id = ?, dns_zone_id = ? \
             WHERE id = ?",
        )
        .bind(&cluster.name)
        .bind(cluster.region_id)
        .bind(&cluster.ingress_domain)
        .bind(cluster.enabled)
        .bind(cluster.capacity_cpu_milli)
        .bind(cluster.capacity_memory_bytes)
        .bind(cluster.capacity_storage_bytes)
        .bind(cluster.dns_server_id)
        .bind(&cluster.dns_zone_id)
        .bind(cluster.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn delete_app_cluster(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM app_cluster WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    // ----- App deployments -----

    async fn list_user_app_deployments(&self, user_id: u64) -> DbResult<Vec<AppDeployment>> {
        Ok(sqlx::query_as(
            "SELECT * FROM app_deployment WHERE user_id = ? AND deleted = 0 ORDER BY created DESC",
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_all_app_deployments(&self) -> DbResult<Vec<AppDeployment>> {
        Ok(
            sqlx::query_as("SELECT * FROM app_deployment WHERE deleted = 0 ORDER BY id")
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn admin_list_app_deployments_filtered(
        &self,
        limit: u64,
        offset: u64,
        filter: &AppDeploymentFilter,
    ) -> DbResult<(Vec<AppDeployment>, u64)> {
        let mut query = FilteredQuery::new("app_deployment");
        if !filter.include_deleted {
            query.eq("deleted", false);
        }
        if let Some(user_id) = filter.user_id {
            query.eq("user_id", user_id);
        }
        if let Some(app_id) = filter.app_id {
            query.eq("app_id", app_id);
        }
        if let Some(cluster_id) = filter.cluster_id {
            query.eq("cluster_id", cluster_id);
        }
        if let Some(region_id) = filter.region_id {
            // A deployment's region comes from its cluster, so match against
            // every cluster in the region rather than joining.
            let (count, data) = query.next();
            for q in [count, data] {
                q.push("cluster_id IN (SELECT id FROM app_cluster WHERE region_id = ")
                    .push_bind(region_id)
                    .push(")");
            }
        }
        if let Some(status) = filter.status {
            query.eq("status", status);
        }
        if let Some(desired_state) = filter.desired_state {
            query.eq("desired_state", desired_state);
        }
        if let Some(term) = filter
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            query.search(&["name", "hostname", "custom_domain"], term);
        }
        query.fetch(&self.db, "id DESC", limit, offset).await
    }

    async fn get_app_deployment(&self, id: u64) -> DbResult<AppDeployment> {
        Ok(sqlx::query_as("SELECT * FROM app_deployment WHERE id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_app_deployment_by_line_item(&self, line_item_id: u64) -> DbResult<AppDeployment> {
        Ok(
            sqlx::query_as("SELECT * FROM app_deployment WHERE subscription_line_item_id = ?")
                .bind(line_item_id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn list_app_deployments_by_line_items(
        &self,
        line_item_ids: &[u64],
    ) -> DbResult<Vec<AppDeployment>> {
        if line_item_ids.is_empty() {
            return Ok(vec![]);
        }
        let mut query = sqlx::QueryBuilder::new(
            "SELECT * FROM app_deployment WHERE subscription_line_item_id IN (",
        );
        let mut separated = query.separated(", ");
        for id in line_item_ids {
            separated.push_bind(id);
        }
        query.push(")");
        Ok(query.build_query_as().fetch_all(&self.db).await?)
    }

    async fn find_app_deployment_by_cluster_name(
        &self,
        cluster_id: u64,
        name: &str,
    ) -> DbResult<Option<AppDeployment>> {
        Ok(sqlx::query_as(
            "SELECT * FROM app_deployment WHERE cluster_id = ? AND name = ? AND deleted = 0 LIMIT 1",
        )
        .bind(cluster_id)
        .bind(name)
        .fetch_optional(&self.db)
        .await?)
    }

    async fn find_app_deployment_by_custom_domain(
        &self,
        domain: &str,
    ) -> DbResult<Option<AppDeployment>> {
        Ok(sqlx::query_as(
            "SELECT * FROM app_deployment WHERE custom_domain = ? AND deleted = 0 LIMIT 1",
        )
        .bind(domain)
        .fetch_optional(&self.db)
        .await?)
    }

    async fn insert_app_deployment(&self, deployment: &AppDeployment) -> DbResult<u64> {
        let res = sqlx::query(
            "INSERT INTO app_deployment (user_id, app_id, cluster_id, resource_multiplier, subscription_line_item_id, \
             name, namespace, hostname, custom_domain, config, desired_state, status, status_message) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) returning id",
        )
        .bind(deployment.user_id)
        .bind(deployment.app_id)
        .bind(deployment.cluster_id)
        .bind(deployment.resource_multiplier.max(1))
        .bind(deployment.subscription_line_item_id)
        .bind(&deployment.name)
        .bind(&deployment.namespace)
        .bind(&deployment.hostname)
        .bind(&deployment.custom_domain)
        .bind(&deployment.config)
        .bind(deployment.desired_state)
        .bind(deployment.status)
        .bind(&deployment.status_message)
        .fetch_one(&self.db)
        .await?;
        Ok(res.try_get(0)?)
    }

    async fn update_app_deployment(&self, deployment: &AppDeployment) -> DbResult<()> {
        sqlx::query(
            "UPDATE app_deployment SET name = ?, namespace = ?, hostname = ?, custom_domain = ?, \
             custom_domain_verified = ?, config = ?, desired_state = ?, status = ?, \
             status_message = ?, resource_multiplier = ?, deleted = ? WHERE id = ?",
        )
        .bind(&deployment.name)
        .bind(&deployment.namespace)
        .bind(&deployment.hostname)
        .bind(&deployment.custom_domain)
        .bind(deployment.custom_domain_verified)
        .bind(&deployment.config)
        .bind(deployment.desired_state)
        .bind(deployment.status)
        .bind(&deployment.status_message)
        .bind(deployment.resource_multiplier.max(1))
        .bind(deployment.deleted)
        .bind(deployment.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn set_app_deployment_custom_domain_verified(&self, id: u64) -> DbResult<()> {
        sqlx::query("UPDATE app_deployment SET custom_domain_verified = 1 WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn set_app_deployment_public_port(&self, id: u64, port: Option<u16>) -> DbResult<()> {
        sqlx::query("UPDATE app_deployment SET public_port = ? WHERE id = ?")
            .bind(port)
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn update_app_deployment_usage(
        &self,
        id: u64,
        cpu_milli: u32,
        memory_bytes: u64,
        storage_bytes: Option<u64>,
    ) -> DbResult<()> {
        sqlx::query(
            "UPDATE app_deployment SET usage_cpu_milli = ?, usage_memory_bytes = ?, \
             usage_storage_bytes = ?, usage_collected = CURRENT_TIMESTAMP WHERE id = ?",
        )
        .bind(cpu_milli)
        .bind(memory_bytes)
        .bind(storage_bytes)
        .bind(id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn replace_app_deployment_usage_breakdown(
        &self,
        id: u64,
        services: &[AppDeploymentServiceUsage],
        volumes: &[AppDeploymentVolumeUsage],
    ) -> DbResult<()> {
        // One transaction so a reader never sees the delete without the insert:
        // an empty breakdown means "nothing observed", which is a different
        // answer from the one being written.
        let mut tx = self.db.begin().await?;
        sqlx::query("DELETE FROM app_deployment_service_usage WHERE deployment_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM app_deployment_volume_usage WHERE deployment_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for s in services {
            sqlx::query(
                "INSERT INTO app_deployment_service_usage (deployment_id, service, cpu_milli, \
                 memory_bytes, collected) VALUES (?, ?, ?, ?, ?)",
            )
            .bind(id)
            .bind(&s.service)
            .bind(s.cpu_milli)
            .bind(s.memory_bytes)
            .bind(s.collected)
            .execute(&mut *tx)
            .await?;
        }
        for v in volumes {
            sqlx::query(
                "INSERT INTO app_deployment_volume_usage (deployment_id, service, name, \
                 storage_bytes, collected) VALUES (?, ?, ?, ?, ?)",
            )
            .bind(id)
            .bind(&v.service)
            .bind(&v.name)
            .bind(v.storage_bytes)
            .bind(v.collected)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn list_app_deployment_usage_breakdown(
        &self,
        ids: &[u64],
    ) -> DbResult<(
        Vec<AppDeploymentServiceUsage>,
        Vec<AppDeploymentVolumeUsage>,
    )> {
        if ids.is_empty() {
            return Ok((vec![], vec![]));
        }
        let placeholders = vec!["?"; ids.len()].join(",");
        let services_sql = format!(
            "SELECT * FROM app_deployment_service_usage WHERE deployment_id IN ({placeholders}) \
             ORDER BY deployment_id, service"
        );
        let volumes_sql = format!(
            "SELECT * FROM app_deployment_volume_usage WHERE deployment_id IN ({placeholders}) \
             ORDER BY deployment_id, service, name"
        );
        let mut services = sqlx::query_as(&services_sql);
        let mut volumes = sqlx::query_as(&volumes_sql);
        for id in ids {
            services = services.bind(id);
            volumes = volumes.bind(id);
        }
        Ok((
            services.fetch_all(&self.db).await?,
            volumes.fetch_all(&self.db).await?,
        ))
    }

    async fn list_app_deployment_backups(
        &self,
        deployment_id: u64,
    ) -> DbResult<Vec<AppDeploymentBackup>> {
        Ok(sqlx::query_as(
            "SELECT * FROM app_deployment_backup WHERE deployment_id = ? AND deleted = 0 \
             ORDER BY created DESC, id DESC",
        )
        .bind(deployment_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn list_app_deployment_backups_paginated(
        &self,
        deployment_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AppDeploymentBackup>, u64)> {
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM app_deployment_backup WHERE deployment_id = ? AND deleted = 0",
        )
        .bind(deployment_id)
        .fetch_one(&self.db)
        .await?;
        let rows = sqlx::query_as(
            "SELECT * FROM app_deployment_backup WHERE deployment_id = ? AND deleted = 0 \
             ORDER BY created DESC, id DESC LIMIT ? OFFSET ?",
        )
        .bind(deployment_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        Ok((rows, total as u64))
    }

    async fn get_app_deployment_backup(&self, id: u64) -> DbResult<AppDeploymentBackup> {
        Ok(
            sqlx::query_as("SELECT * FROM app_deployment_backup WHERE id = ? AND deleted = 0")
                .bind(id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn insert_app_deployment_backup(&self, backup: &AppDeploymentBackup) -> DbResult<u64> {
        Ok(sqlx::query(
            "INSERT INTO app_deployment_backup (deployment_id, run_id, service, method, artifact, \
             object_key, size_bytes, state, message, scheduled, started, completed) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(backup.deployment_id)
        .bind(&backup.run_id)
        .bind(&backup.service)
        .bind(backup.method)
        .bind(&backup.artifact)
        .bind(&backup.object_key)
        .bind(backup.size_bytes)
        .bind(backup.state)
        .bind(&backup.message)
        .bind(backup.scheduled)
        .bind(backup.started)
        .bind(backup.completed)
        .execute(&self.db)
        .await?
        .last_insert_id())
    }

    async fn update_app_deployment_backup(&self, backup: &AppDeploymentBackup) -> DbResult<()> {
        sqlx::query(
            "UPDATE app_deployment_backup SET object_key = ?, size_bytes = ?, state = ?, \
             message = ?, started = ?, completed = ? WHERE id = ?",
        )
        .bind(&backup.object_key)
        .bind(backup.size_bytes)
        .bind(backup.state)
        .bind(&backup.message)
        .bind(backup.started)
        .bind(backup.completed)
        .bind(backup.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn list_active_app_deployment_backups(
        &self,
        cluster_id: u64,
    ) -> DbResult<Vec<AppDeploymentBackup>> {
        Ok(sqlx::query_as(
            "SELECT b.* FROM app_deployment_backup b \
             JOIN app_deployment d ON d.id = b.deployment_id \
             WHERE d.cluster_id = ? AND b.deleted = 0 AND b.state IN (?, ?) \
             ORDER BY b.id",
        )
        .bind(cluster_id)
        .bind(AppBackupState::Pending)
        .bind(AppBackupState::Running)
        .fetch_all(&self.db)
        .await?)
    }

    async fn last_scheduled_app_deployment_backup(
        &self,
        deployment_id: u64,
    ) -> DbResult<Option<DateTime<Utc>>> {
        // Deleted rows count: retention prunes old runs, and forgetting that a
        // run happened because its artifact was pruned would restart the
        // schedule from zero on every sweep.
        Ok(sqlx::query_scalar(
            "SELECT MAX(created) FROM app_deployment_backup \
             WHERE deployment_id = ? AND scheduled = 1",
        )
        .bind(deployment_id)
        .fetch_one(&self.db)
        .await?)
    }

    async fn delete_app_deployment_backup(&self, id: u64) -> DbResult<()> {
        sqlx::query("UPDATE app_deployment_backup SET deleted = 1 WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn delete_app_deployment(&self, id: u64) -> DbResult<()> {
        sqlx::query("UPDATE app_deployment SET deleted = 1, public_port = NULL WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn hard_delete_app_deployment(&self, id: u64) -> DbResult<()> {
        let mut tx = self.db.begin().await?;

        // Resolve the deployment's subscription (via its line item) before the
        // row goes, so the billing records can be cleaned up too.
        let subscription_id: Option<u64> = sqlx::query_scalar(
            "select li.subscription_id from app_deployment d \
             join subscription_line_item li on li.id = d.subscription_line_item_id \
             where d.id = ?",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;

        // Delete the deployment first — it holds the FK to subscription_line_item.
        sqlx::query("delete from app_deployment where id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;

        if let Some(subscription_id) = subscription_id {
            // A deployment normally owns its subscription outright. If the
            // subscription also bills something else (a VM or another
            // deployment), leave the billing rows alone rather than destroying
            // another resource's billing — and its FK — with it.
            let still_billed: i64 = sqlx::query_scalar(
                "select (select count(*) from vm v \
                         join subscription_line_item li on li.id = v.subscription_line_item_id \
                         where li.subscription_id = ?) \
                      + (select count(*) from app_deployment d \
                         join subscription_line_item li on li.id = d.subscription_line_item_id \
                         where li.subscription_id = ?)",
            )
            .bind(subscription_id)
            .bind(subscription_id)
            .fetch_one(&mut *tx)
            .await?;

            // subscription_payment has no ON DELETE CASCADE so it must be
            // cleared first; subscription_line_item does cascade from
            // subscription.
            if still_billed == 0 {
                record_onchain_address_owners(&mut tx, subscription_id, None).await?;
                sqlx::query("delete from subscription_payment where subscription_id = ?")
                    .bind(subscription_id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("delete from subscription where id = ?")
                    .bind(subscription_id)
                    .execute(&mut *tx)
                    .await?;
            }
        }

        tx.commit().await?;
        Ok(())
    }
}

#[cfg(feature = "nostr-domain")]
#[async_trait]
impl LNVPSNostrDb for LNVpsDbMysql {
    async fn get_handle(&self, handle_id: u64) -> DbResult<NostrDomainHandle> {
        Ok(
            sqlx::query_as("select * from nostr_domain_handle where id=?")
                .bind(handle_id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn get_handle_by_name(
        &self,
        domain_id: u64,
        handle: &str,
    ) -> DbResult<NostrDomainHandle> {
        Ok(
            sqlx::query_as("select * from nostr_domain_handle where domain_id=? and handle=?")
                .bind(domain_id)
                .bind(handle)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn insert_handle(&self, handle: &NostrDomainHandle) -> DbResult<u64> {
        Ok(
            sqlx::query(
                "insert into nostr_domain_handle(domain_id,handle,pubkey,relays) values(?,?,?,?) returning id",
            )
                .bind(handle.domain_id)
                .bind(&handle.handle)
                .bind(&handle.pubkey)
                .bind(&handle.relays)
                .fetch_one(&self.db)
                .await?
                .try_get(0)?,
        )
    }

    async fn update_handle(&self, handle: &NostrDomainHandle) -> DbResult<()> {
        sqlx::query("update nostr_domain_handle set handle=?,pubkey=?,relays=? where id=?")
            .bind(&handle.handle)
            .bind(&handle.pubkey)
            .bind(&handle.relays)
            .bind(handle.id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn delete_handle(&self, handle_id: u64) -> DbResult<()> {
        sqlx::query("delete from nostr_domain_handle where id=?")
            .bind(handle_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn list_handles(&self, domain_id: u64) -> DbResult<Vec<NostrDomainHandle>> {
        Ok(
            sqlx::query_as("select * from nostr_domain_handle where domain_id=?")
                .bind(domain_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn get_domain(&self, id: u64) -> DbResult<NostrDomain> {
        Ok(sqlx::query_as("select *,(select count(1) from nostr_domain_handle where domain_id=nostr_domain.id) handles from nostr_domain where id=?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_domain_by_name(&self, name: &str) -> DbResult<NostrDomain> {
        Ok(sqlx::query_as("select *,(select count(1) from nostr_domain_handle where domain_id=nostr_domain.id) handles from nostr_domain where name=?")
            .bind(name)
            .fetch_one(&self.db)
            .await?)
    }

    async fn get_domain_by_activation_hash(&self, hash: &str) -> DbResult<NostrDomain> {
        Ok(sqlx::query_as("select *,(select count(1) from nostr_domain_handle where domain_id=nostr_domain.id) handles from nostr_domain where activation_hash=?")
            .bind(hash)
            .fetch_one(&self.db)
            .await?)
    }

    async fn list_domains(&self, owner_id: u64) -> DbResult<Vec<NostrDomain>> {
        Ok(sqlx::query_as("select *,(select count(1) from nostr_domain_handle where domain_id=nostr_domain.id) handles from nostr_domain where owner_id=?")
            .bind(owner_id)
            .fetch_all(&self.db)
            .await?)
    }

    async fn insert_domain(&self, domain: &NostrDomain) -> DbResult<u64> {
        Ok(
            sqlx::query(
                "insert into nostr_domain(owner_id,name,relays,activation_hash,http_only) values(?,?,?,?,?) returning id",
            )
            .bind(domain.owner_id)
            .bind(&domain.name)
            .bind(&domain.relays)
            .bind(&domain.activation_hash)
            .bind(domain.http_only)
            .fetch_one(&self.db)
            .await?
            .try_get(0)?,
        )
    }

    async fn delete_domain(&self, domain_id: u64) -> DbResult<()> {
        sqlx::query("delete from nostr_domain where id = ?")
            .bind(domain_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn list_all_domains(&self) -> DbResult<Vec<NostrDomain>> {
        Ok(sqlx::query_as("select *,(select count(1) from nostr_domain_handle where domain_id=nostr_domain.id) handles from nostr_domain")
            .fetch_all(&self.db)
            .await?)
    }

    async fn list_active_domains(&self) -> DbResult<Vec<NostrDomain>> {
        Ok(sqlx::query_as("select *,(select count(1) from nostr_domain_handle where domain_id=nostr_domain.id) handles from nostr_domain where enabled=1")
            .fetch_all(&self.db)
            .await?)
    }

    async fn list_disabled_domains(&self) -> DbResult<Vec<NostrDomain>> {
        Ok(sqlx::query_as("select *,(select count(1) from nostr_domain_handle where domain_id=nostr_domain.id) handles from nostr_domain where enabled=0")
            .fetch_all(&self.db)
            .await?)
    }

    async fn enable_domain_with_https(&self, domain_id: u64) -> DbResult<()> {
        sqlx::query(
            "update nostr_domain set enabled=1, http_only=0, last_status_change=CURRENT_TIMESTAMP where id=?",
        )
        .bind(domain_id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn enable_domain_http_only(&self, domain_id: u64) -> DbResult<()> {
        sqlx::query(
            "update nostr_domain set enabled=1, http_only=1, last_status_change=CURRENT_TIMESTAMP where id=?",
        )
        .bind(domain_id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn disable_domain(&self, domain_id: u64) -> DbResult<()> {
        sqlx::query(
            "update nostr_domain set enabled=0, last_status_change=CURRENT_TIMESTAMP where id=?",
        )
        .bind(domain_id)
        .execute(&self.db)
        .await?;
        Ok(())
    }
}

#[cfg(feature = "admin")]
#[async_trait]
impl AdminDb for LNVpsDbMysql {
    async fn get_user_permissions(
        &self,
        user_id: u64,
    ) -> DbResult<std::collections::HashSet<(u16, u16)>> {
        let query = r#"
            SELECT DISTINCT rp.resource, rp.action
            FROM admin_role_assignments ara
            JOIN admin_role_permissions rp ON ara.role_id = rp.role_id
            WHERE ara.user_id = ?
            AND (ara.expires_at IS NULL OR ara.expires_at > NOW())
        "#;

        let rows = sqlx::query_as::<_, (u16, u16)>(query)
            .bind(user_id)
            .fetch_all(&self.db)
            .await?;

        Ok(rows.into_iter().collect())
    }

    async fn get_user_roles(&self, user_id: u64) -> DbResult<Vec<u64>> {
        let query = r#"
            SELECT role_id
            FROM admin_role_assignments
            WHERE user_id = ?
            AND (expires_at IS NULL OR expires_at > NOW())
        "#;

        let rows = sqlx::query_scalar::<_, u64>(query)
            .bind(user_id)
            .fetch_all(&self.db)
            .await?;

        Ok(rows)
    }

    async fn is_admin_user(&self, user_id: u64) -> DbResult<bool> {
        let query = r#"
            SELECT COUNT(*) > 0
            FROM admin_role_assignments
            WHERE user_id = ?
            AND (expires_at IS NULL OR expires_at > NOW())
        "#;

        let has_role = sqlx::query_scalar::<_, bool>(query)
            .bind(user_id)
            .fetch_one(&self.db)
            .await?;

        Ok(has_role)
    }

    async fn assign_user_role(&self, user_id: u64, role_id: u64, assigned_by: u64) -> DbResult<()> {
        let query = r#"
            INSERT INTO admin_role_assignments (user_id, role_id, assigned_by)
            VALUES (?, ?, ?)
            ON DUPLICATE KEY UPDATE
                assigned_by = VALUES(assigned_by),
                assigned_at = CURRENT_TIMESTAMP,
                expires_at = NULL
        "#;

        sqlx::query(query)
            .bind(user_id)
            .bind(role_id)
            .bind(assigned_by)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn revoke_user_role(&self, user_id: u64, role_id: u64) -> DbResult<()> {
        let query = r#"
            DELETE FROM admin_role_assignments
            WHERE user_id = ? AND role_id = ?
        "#;

        sqlx::query(query)
            .bind(user_id)
            .bind(role_id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn create_role(&self, name: &str, description: Option<&str>) -> DbResult<u64> {
        let query = r#"
            INSERT INTO admin_roles (name, description, is_system_role)
            VALUES (?, ?, false)
        "#;

        let result = sqlx::query(query)
            .bind(name)
            .bind(description)
            .execute(&self.db)
            .await?;

        Ok(result.last_insert_id())
    }

    async fn get_role(&self, role_id: u64) -> DbResult<AdminRole> {
        let query = r#"
            SELECT *
            FROM admin_roles
            WHERE id = ?
        "#;

        let role = sqlx::query_as::<_, AdminRole>(query)
            .bind(role_id)
            .fetch_one(&self.db)
            .await?;

        Ok(role)
    }

    async fn get_role_by_name(&self, name: &str) -> DbResult<AdminRole> {
        let query = r#"
            SELECT *
            FROM admin_roles
            WHERE name = ?
        "#;

        let role = sqlx::query_as::<_, AdminRole>(query)
            .bind(name)
            .fetch_one(&self.db)
            .await?;

        Ok(role)
    }

    async fn list_roles(&self) -> DbResult<Vec<AdminRole>> {
        let query = r#"
            SELECT *
            FROM admin_roles
            ORDER BY is_system_role DESC, name ASC
        "#;

        let roles = sqlx::query_as::<_, AdminRole>(query)
            .fetch_all(&self.db)
            .await?;

        Ok(roles)
    }

    async fn list_roles_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AdminRole>, u64)> {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admin_roles")
            .fetch_one(&self.db)
            .await?;
        let rows = sqlx::query_as(
            "SELECT * FROM admin_roles ORDER BY is_system_role DESC, name ASC LIMIT ? OFFSET ?",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        Ok((rows, total as u64))
    }

    async fn update_role(&self, role: &AdminRole) -> DbResult<()> {
        let query = r#"
            UPDATE admin_roles
            SET name = ?, description = ?
            WHERE id = ? AND is_system_role = false
        "#;

        let result = sqlx::query(query)
            .bind(&role.name)
            .bind(&role.description)
            .bind(role.id)
            .execute(&self.db)
            .await?;

        if result.rows_affected() == 0 {
            return Err(DbError::Source(
                anyhow!("Role not found or is a system role (cannot be updated)")
                    .into_boxed_dyn_error(),
            ));
        }

        Ok(())
    }

    async fn delete_role(&self, role_id: u64) -> DbResult<()> {
        // First check if role has any assignments
        let assignments_count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM admin_role_assignments WHERE role_id = ?",
        )
        .bind(role_id)
        .fetch_one(&self.db)
        .await?;

        if assignments_count > 0 {
            return Err(DbError::Source(
                anyhow!(
                    "Cannot delete role: {} active user assignments exist",
                    assignments_count
                )
                .into_boxed_dyn_error(),
            ));
        }

        let query = r#"
            DELETE FROM admin_roles
            WHERE id = ? AND is_system_role = false
        "#;

        let result = sqlx::query(query).bind(role_id).execute(&self.db).await?;

        if result.rows_affected() == 0 {
            return Err(DbError::Source(
                anyhow!("Role not found or is a system role (cannot be deleted)")
                    .into_boxed_dyn_error(),
            ));
        }

        Ok(())
    }

    async fn add_role_permission(&self, role_id: u64, resource: u16, action: u16) -> DbResult<()> {
        let query = r#"
            INSERT IGNORE INTO admin_role_permissions (role_id, resource, action)
            VALUES (?, ?, ?)
        "#;

        sqlx::query(query)
            .bind(role_id)
            .bind(resource)
            .bind(action)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn remove_role_permission(
        &self,
        role_id: u64,
        resource: u16,
        action: u16,
    ) -> DbResult<()> {
        let query = r#"
            DELETE FROM admin_role_permissions
            WHERE role_id = ? AND resource = ? AND action = ?
        "#;

        sqlx::query(query)
            .bind(role_id)
            .bind(resource)
            .bind(action)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn get_role_permissions(&self, role_id: u64) -> DbResult<Vec<(u16, u16)>> {
        let query = r#"
            SELECT resource, action
            FROM admin_role_permissions
            WHERE role_id = ?
            ORDER BY resource, action
        "#;

        let permissions = sqlx::query_as::<_, (u16, u16)>(query)
            .bind(role_id)
            .fetch_all(&self.db)
            .await?;

        Ok(permissions)
    }

    async fn get_user_role_assignments(&self, user_id: u64) -> DbResult<Vec<AdminRoleAssignment>> {
        let query = r#"
            SELECT *
            FROM admin_role_assignments
            WHERE user_id = ?
            ORDER BY assigned_at DESC
        "#;

        let assignments = sqlx::query_as::<_, AdminRoleAssignment>(query)
            .bind(user_id)
            .fetch_all(&self.db)
            .await?;

        Ok(assignments)
    }

    async fn count_role_users(&self, role_id: u64) -> DbResult<u64> {
        let query = r#"
            SELECT COUNT(*)
            FROM admin_role_assignments
            WHERE role_id = ?
            AND (expires_at IS NULL OR expires_at > NOW())
        "#;

        let count = sqlx::query_scalar::<_, i64>(query)
            .bind(role_id)
            .fetch_one(&self.db)
            .await?;

        Ok(count as u64)
    }

    async fn admin_list_users(
        &self,
        limit: u64,
        offset: u64,
        filters: &crate::UserFilters,
    ) -> DbResult<(Vec<crate::AdminUserInfo>, u64)> {
        // Validate the pubkey search up front so we can return a clear error.
        let search_param = if let Some(pubkey) = filters.search_pubkey.as_deref() {
            if pubkey.len() == 64 {
                Some(pubkey.to_uppercase())
            } else {
                return Err(DbError::Source(
                    anyhow::anyhow!("Search only supports 64-character hex pubkeys")
                        .into_boxed_dyn_error(),
                ));
            }
        } else {
            None
        };

        // Build WHERE conditions. The bind order below must match the order in
        // which conditions are pushed here (and is reused for the count query).
        let mut conditions: Vec<&str> = Vec::new();
        if search_param.is_some() {
            conditions.push("HEX(u.pubkey) = ?");
        }
        if filters.region_id.is_some() {
            conditions.push(
                "EXISTS(SELECT 1 FROM vm v \
                 JOIN vm_host h ON v.host_id = h.id \
                 WHERE v.user_id = u.id AND v.deleted = 0 AND h.region_id = ?)",
            );
        }
        if filters.role.is_some() {
            conditions.push(
                "EXISTS(SELECT 1 FROM admin_role_assignments ara \
                 JOIN admin_roles r ON ara.role_id = r.id \
                 WHERE ara.user_id = u.id AND r.name = ? \
                 AND (ara.expires_at IS NULL OR ara.expires_at > NOW()))",
            );
        }
        if let Some(has_vms) = filters.has_vms {
            conditions.push(if has_vms {
                "EXISTS(SELECT 1 FROM vm v WHERE v.user_id = u.id AND v.deleted = 0)"
            } else {
                "NOT EXISTS(SELECT 1 FROM vm v WHERE v.user_id = u.id AND v.deleted = 0)"
            });
        }

        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!(" WHERE {} ", conditions.join(" AND "))
        };

        // Single query to get all user data with stats
        let query = format!(
            r#"
            SELECT 
                u.id,
                u.pubkey,
                u.created,
                u.email,
                u.email_hash,
                u.email_verified,
                u.email_verify_token,
                u.contact_nip17,
                u.contact_email,
                u.contact_telegram,
                u.telegram_chat_id,
                u.telegram_link_token,
                u.contact_whatsapp,
                u.whatsapp_number,
                u.whatsapp_verified,
                u.whatsapp_verify_code,
                u.whatsapp_verify_attempts,
                u.country_code,
                u.billing_name,
                u.billing_address_1,
                u.billing_address_2,
                u.billing_city,
                u.billing_state,
                u.billing_postcode,
                u.billing_tax_id,
                u.geo_country_code,
                u.geo_ip,
                u.geo_updated,
                u.account_type,
                EXISTS(SELECT 1 FROM user_payment_method pm WHERE pm.user_id = u.id AND pm.provider = 'nwc' AND pm.enabled = 1) as has_nwc,
                COALESCE(vm_stats.vm_count, 0) as vm_count,
                CASE WHEN admin_roles.user_id IS NOT NULL THEN 1 ELSE 0 END as is_admin
            FROM users u
            LEFT JOIN (
                SELECT 
                    user_id, 
                    COUNT(*) as vm_count
                FROM vm 
                WHERE deleted = 0 
                GROUP BY user_id
            ) vm_stats ON u.id = vm_stats.user_id
            LEFT JOIN (
                SELECT DISTINCT user_id
                FROM admin_role_assignments
                WHERE expires_at IS NULL OR expires_at > NOW()
            ) admin_roles ON u.id = admin_roles.user_id
            {}
            ORDER BY u.id
            LIMIT ? OFFSET ?
        "#,
            where_clause
        );

        let mut query_builder = sqlx::query_as::<_, crate::AdminUserInfo>(&query);

        // Bind filter params in the same order the conditions were pushed above.
        if let Some(ref pubkey_hex) = search_param {
            query_builder = query_builder.bind(pubkey_hex.clone());
        }
        if let Some(region_id) = filters.region_id {
            query_builder = query_builder.bind(region_id);
        }
        if let Some(ref role) = filters.role {
            query_builder = query_builder.bind(role.clone());
        }

        let users = query_builder
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db)
            .await?;

        // Get total count
        let count_query = format!("SELECT COUNT(*) FROM users u {}", where_clause);
        let mut count_query_builder = sqlx::query_scalar::<_, i64>(&count_query);

        if let Some(ref pubkey_hex) = search_param {
            count_query_builder = count_query_builder.bind(pubkey_hex.clone());
        }
        if let Some(region_id) = filters.region_id {
            count_query_builder = count_query_builder.bind(region_id);
        }
        if let Some(ref role) = filters.role {
            count_query_builder = count_query_builder.bind(role.clone());
        }

        let total = count_query_builder.fetch_one(&self.db).await? as u64;

        Ok((users, total))
    }

    async fn admin_find_user_by_email_hash(
        &self,
        hash: &[u8; 32],
    ) -> DbResult<Option<crate::AdminUserInfo>> {
        let user = sqlx::query_as::<_, crate::AdminUserInfo>(
            r#"
            SELECT 
                u.id,
                u.pubkey,
                u.created,
                u.email,
                u.email_hash,
                u.email_verified,
                u.email_verify_token,
                u.contact_nip17,
                u.contact_email,
                u.contact_telegram,
                u.telegram_chat_id,
                u.telegram_link_token,
                u.contact_whatsapp,
                u.whatsapp_number,
                u.whatsapp_verified,
                u.whatsapp_verify_code,
                u.whatsapp_verify_attempts,
                u.country_code,
                u.billing_name,
                u.billing_address_1,
                u.billing_address_2,
                u.billing_city,
                u.billing_state,
                u.billing_postcode,
                u.billing_tax_id,
                u.geo_country_code,
                u.geo_ip,
                u.geo_updated,
                u.account_type,
                EXISTS(SELECT 1 FROM user_payment_method pm WHERE pm.user_id = u.id AND pm.provider = 'nwc' AND pm.enabled = 1) as has_nwc,
                COALESCE(vm_stats.vm_count, 0) as vm_count,
                CASE WHEN admin_roles.user_id IS NOT NULL THEN 1 ELSE 0 END as is_admin
            FROM users u
            LEFT JOIN (
                SELECT 
                    user_id, 
                    COUNT(*) as vm_count
                FROM vm 
                WHERE deleted = 0 
                GROUP BY user_id
            ) vm_stats ON u.id = vm_stats.user_id
            LEFT JOIN (
                SELECT DISTINCT user_id
                FROM admin_role_assignments
                WHERE expires_at IS NULL OR expires_at > NOW()
            ) admin_roles ON u.id = admin_roles.user_id
            WHERE u.email_hash = ?
            LIMIT 1
            "#,
        )
        .bind(hash.as_slice())
        .fetch_optional(&self.db)
        .await?;

        Ok(user)
    }

    async fn admin_list_regions(&self, limit: u64, offset: u64) -> DbResult<(Vec<Region>, u64)> {
        // Get total count
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM region")
            .fetch_one(&self.db)
            .await?;

        // Get paginated results
        let regions =
            sqlx::query_as::<_, Region>("SELECT * FROM region ORDER BY name LIMIT ? OFFSET ?")
                .bind(limit)
                .bind(offset)
                .fetch_all(&self.db)
                .await?;

        Ok((regions, total as u64))
    }

    async fn admin_create_region(
        &self,
        name: &str,
        enabled: bool,
        company_id: u64,
        country_code: Option<&str>,
    ) -> DbResult<u64> {
        let id = sqlx::query_scalar::<_, u64>(
            "INSERT INTO region (name, enabled, company_id, country_code) VALUES (?, ?, ?, ?) RETURNING id",
        )
        .bind(name)
        .bind(enabled)
        .bind(company_id)
        .bind(country_code)
        .fetch_one(&self.db)
        .await?;

        Ok(id)
    }

    async fn admin_update_region(&self, region: &Region) -> DbResult<()> {
        sqlx::query(
            "UPDATE region SET name = ?, enabled = ?, company_id = ?, country_code = ? WHERE id = ?",
        )
            .bind(&region.name)
            .bind(region.enabled)
            .bind(region.company_id)
            .bind(region.country_code.as_deref())
            .bind(region.id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn admin_delete_region(&self, region_id: u64) -> DbResult<()> {
        // First check if any hosts are assigned to this region
        let host_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM vm_host WHERE region_id = ? AND deleted = 0")
                .bind(region_id)
                .fetch_one(&self.db)
                .await?;

        if host_count > 0 {
            return Err(DbError::Source(
                anyhow!("Cannot delete region with {} assigned hosts", host_count)
                    .into_boxed_dyn_error(),
            ));
        }

        // Disable the region instead of deleting to preserve referential integrity
        sqlx::query("UPDATE region SET enabled = ? WHERE id = ?")
            .bind(false)
            .bind(region_id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn admin_count_region_hosts(&self, region_id: u64) -> DbResult<u64> {
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM vm_host WHERE region_id = ? AND deleted = 0")
                .bind(region_id)
                .fetch_one(&self.db)
                .await?;

        Ok(count as u64)
    }

    /// Delete a host: removed outright when no VM ever ran on it, otherwise
    /// flagged `deleted` so historical VMs keep resolving their host.
    async fn admin_delete_host(&self, host_id: u64) -> DbResult<()> {
        // The host must exist, so deleting an unknown id is an error rather
        // than a silent no-op.
        let host = self.get_host(host_id).await?;
        if host.deleted {
            return Err(DbError::Source(
                anyhow!("Host is already deleted").into_boxed_dyn_error(),
            ));
        }

        let active_vms: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM vm WHERE host_id = ? AND deleted = false")
                .bind(host_id)
                .fetch_one(&self.db)
                .await?;

        if active_vms > 0 {
            return Err(DbError::Source(
                anyhow!("Cannot delete host with {} active VMs", active_vms).into_boxed_dyn_error(),
            ));
        }

        // Soft-deleted VMs still hold foreign keys into vm_host and
        // vm_host_disk, and those rows are billing history that must be kept,
        // so a host that ever ran a VM can only be flagged as deleted. A host
        // with no history at all (added by mistake, or never used) is removed
        // outright so the table does not accumulate junk.
        let historic_vms: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vm WHERE host_id = ?")
            .bind(host_id)
            .fetch_one(&self.db)
            .await?;

        if historic_vms > 0 {
            sqlx::query("UPDATE vm_host SET deleted = 1, enabled = 0 WHERE id = ?")
                .bind(host_id)
                .execute(&self.db)
                .await?;

            return Ok(());
        }

        let mut tx = self.db.begin().await?;

        sqlx::query("DELETE FROM vm_host_disk WHERE host_id = ?")
            .bind(host_id)
            .execute(&mut *tx)
            .await?;

        sqlx::query("DELETE FROM vm_host WHERE id = ?")
            .bind(host_id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;

        Ok(())
    }

    async fn admin_get_region_stats(&self, region_id: u64) -> DbResult<RegionStats> {
        // Get comprehensive region statistics with a single efficient query
        // Use CAST to ensure we get the right SQL types for Rust compatibility
        // Host aggregates (cpu/memory) must be summed over the deduplicated host
        // set. Using SUM(DISTINCT h.cpu) deduplicated by *value*, so two hosts
        // with identical cpu/memory were counted once. Compute host totals and
        // VM/IP counts in separate subqueries to avoid both the value-dedup bug
        // and row multiplication from the joins.
        #[allow(clippy::type_complexity)]
        let row: (
            i64,
            i64,
            Option<u64>,
            Option<u64>,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
        ) = sqlx::query_as(
            r#"
            SELECT
                (SELECT COUNT(*) FROM vm_host WHERE region_id = ? AND deleted = 0) as host_count,
                (SELECT COUNT(*) FROM vm v
                    JOIN vm_host h ON v.host_id = h.id
                    WHERE h.region_id = ? AND v.deleted = 0) as total_vms,
                CAST((SELECT COALESCE(SUM(cpu), 0) FROM vm_host WHERE region_id = ? AND deleted = 0) AS UNSIGNED) as total_cpu_cores,
                CAST((SELECT COALESCE(SUM(memory), 0) FROM vm_host WHERE region_id = ? AND deleted = 0) AS UNSIGNED) as total_memory_bytes,
                (SELECT COUNT(*) FROM vm_ip_assignment ip
                    JOIN vm v ON ip.vm_id = v.id
                    JOIN vm_host h ON v.host_id = h.id
                    WHERE h.region_id = ? AND v.deleted = 0 AND ip.deleted = 0) as total_ip_assignments,
                -- Address family is derived from the range CIDR: only IPv6 CIDRs contain ':'
                (SELECT COUNT(*) FROM vm_ip_assignment ip
                    JOIN vm v ON ip.vm_id = v.id
                    JOIN vm_host h ON v.host_id = h.id
                    JOIN ip_range r ON ip.ip_range_id = r.id
                    WHERE h.region_id = ? AND v.deleted = 0 AND ip.deleted = 0
                      AND r.cidr NOT LIKE '%:%') as ipv4_assignments,
                (SELECT COUNT(*) FROM vm_ip_assignment ip
                    JOIN vm v ON ip.vm_id = v.id
                    JOIN vm_host h ON v.host_id = h.id
                    JOIN ip_range r ON ip.ip_range_id = r.id
                    WHERE h.region_id = ? AND v.deleted = 0 AND ip.deleted = 0
                      AND r.cidr LIKE '%:%') as ipv6_assignments,
                (SELECT COUNT(*) FROM ip_range WHERE region_id = ?) as ip_ranges,
                (SELECT COUNT(*) FROM vm_template WHERE region_id = ?) as vm_templates,
                (SELECT COUNT(*) FROM app_cluster WHERE region_id = ?) as app_clusters,
                (SELECT COUNT(*) FROM app_deployment d
                    JOIN app_cluster c ON d.cluster_id = c.id
                    WHERE c.region_id = ? AND d.deleted = 0) as app_deployments,
                (SELECT COUNT(*) FROM tunnel_pool WHERE region_id = ?) as tunnel_pools,
                -- Distinct, because one service may terminate on several
                -- interfaces in the same region.
                (SELECT COUNT(DISTINCT p.vpn_service_id) FROM vpn_service_pool p
                    JOIN tunnel_pool t ON p.tunnel_pool_id = t.id
                    WHERE t.region_id = ?) as vpn_services,
                -- A router carries no region of its own, so it belongs to a
                -- region through the tunnel pools terminating there and the
                -- access policies its IP ranges use. UNION de-duplicates a
                -- router reached both ways.
                (SELECT COUNT(*) FROM (
                    SELECT router_id FROM tunnel_pool WHERE region_id = ?
                    UNION
                    SELECT a.router_id FROM ip_range r
                        JOIN access_policy a ON r.access_policy_id = a.id
                        WHERE r.region_id = ? AND a.router_id IS NOT NULL
                ) routers) as routers
            "#,
        )
        .bind(region_id)
        .bind(region_id)
        .bind(region_id)
        .bind(region_id)
        .bind(region_id)
        .bind(region_id)
        .bind(region_id)
        .bind(region_id)
        .bind(region_id)
        .bind(region_id)
        .bind(region_id)
        .bind(region_id)
        .bind(region_id)
        .bind(region_id)
        .bind(region_id)
        .fetch_one(&self.db)
        .await?;

        Ok(RegionStats {
            host_count: row.0 as u64,
            total_vms: row.1 as u64,
            total_cpu_cores: row.2.unwrap_or(0),
            total_memory_bytes: row.3.unwrap_or(0),
            total_ip_assignments: row.4 as u64,
            ipv4_assignments: row.5 as u64,
            ipv6_assignments: row.6 as u64,
            ip_ranges: row.7 as u64,
            vm_templates: row.8 as u64,
            app_clusters: row.9 as u64,
            app_deployments: row.10 as u64,
            tunnel_pools: row.11 as u64,
            vpn_services: row.12 as u64,
            routers: row.13 as u64,
        })
    }

    async fn admin_transfer_vm(&self, vm_id: u64, new_user_id: u64) -> DbResult<()> {
        let mut tx = self.db.begin().await?;

        // Resolve the subscription linked to this VM so we can move billing too
        let sub_id: (u64,) = sqlx::query_as(
            "SELECT s.id FROM subscription s \
             JOIN subscription_line_item sli ON sli.subscription_id = s.id \
             JOIN vm v ON v.subscription_line_item_id = sli.id \
             WHERE v.id = ?",
        )
        .bind(vm_id)
        .fetch_one(&mut *tx)
        .await?;

        // Move VM ownership and drop the old owner's ssh key reference
        sqlx::query("UPDATE vm SET user_id = ?, ssh_key_id = NULL, user_data_cleared = user_data_cleared OR user_data IS NOT NULL, user_data = NULL WHERE id = ?")
            .bind(new_user_id)
            .bind(vm_id)
            .execute(&mut *tx)
            .await?;

        // Move subscription ownership so renewals bill the new account
        sqlx::query("UPDATE subscription SET user_id = ? WHERE id = ?")
            .bind(new_user_id)
            .bind(sub_id.0)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(())
    }

    async fn admin_list_vm_os_images(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<VmOsImage>, u64)> {
        // Get paginated list of VM OS images
        let images = sqlx::query_as::<_, VmOsImage>(
            "SELECT * FROM vm_os_image ORDER BY id LIMIT ? OFFSET ?",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        // Get total count
        let total_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM vm_os_image")
            .fetch_one(&self.db)
            .await?;

        Ok((images, total_count.0 as u64))
    }

    async fn admin_get_vm_os_image(&self, image_id: u64) -> DbResult<VmOsImage> {
        Ok(sqlx::query_as("SELECT * FROM vm_os_image WHERE id = ?")
            .bind(image_id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn admin_create_vm_os_image(&self, image: &VmOsImage) -> DbResult<u64> {
        let result = sqlx::query(
            r#"
            INSERT INTO vm_os_image (distribution, flavour, version, enabled, release_date, url, cpu_arch, default_username, sha2, sha2_url, encrypted)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#
        )
        .bind(image.distribution as u16)
        .bind(&image.flavour)
        .bind(&image.version)
        .bind(image.enabled)
        .bind(image.release_date)
        .bind(&image.url)
        .bind(image.cpu_arch as u16)
        .bind(&image.default_username)
        .bind(&image.sha2)
        .bind(&image.sha2_url)
        .bind(image.encrypted)
        .execute(&self.db)
        .await?;

        Ok(result.last_insert_id())
    }

    async fn admin_update_vm_os_image(&self, image: &VmOsImage) -> DbResult<()> {
        sqlx::query(
            r#"
            UPDATE vm_os_image 
            SET distribution = ?, flavour = ?, version = ?, enabled = ?, release_date = ?, url = ?, cpu_arch = ?, default_username = ?, sha2 = ?, sha2_url = ?, encrypted = ?
            WHERE id = ?
            "#
        )
        .bind(image.distribution as u16)
        .bind(&image.flavour)
        .bind(&image.version)
        .bind(image.enabled)
        .bind(image.release_date)
        .bind(&image.url)
        .bind(image.cpu_arch as u16)
        .bind(&image.default_username)
        .bind(&image.sha2)
        .bind(&image.sha2_url)
        .bind(image.encrypted)
        .bind(image.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn admin_delete_vm_os_image(&self, image_id: u64) -> DbResult<()> {
        // Check if the image is referenced by any VMs
        let vm_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM vm WHERE image_id = ?")
            .bind(image_id)
            .fetch_one(&self.db)
            .await?;

        if vm_count.0 > 0 {
            return Err(DbError::Source(
                anyhow!(
                    "Cannot delete VM OS image: {} VMs are using this image",
                    vm_count.0
                )
                .into_boxed_dyn_error(),
            ));
        }

        sqlx::query("DELETE FROM vm_os_image WHERE id = ?")
            .bind(image_id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn list_vm_templates_paginated(
        &self,
        limit: i64,
        offset: i64,
    ) -> DbResult<(Vec<VmTemplate>, i64)> {
        // Get paginated list of VM templates
        let templates = sqlx::query_as::<_, VmTemplate>(
            "SELECT * FROM vm_template ORDER BY id LIMIT ? OFFSET ?",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        // Get total count
        let total: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM vm_template")
            .fetch_one(&self.db)
            .await?;

        Ok((templates, total.0))
    }

    async fn update_vm_template(&self, template: &VmTemplate) -> DbResult<()> {
        sqlx::query(
            r#"UPDATE vm_template SET 
               name = ?, enabled = ?, expires = ?, cpu = ?, cpu_mfg = ?, cpu_arch = ?, cpu_features = ?, memory = ?,
               disk_size = ?, disk_type = ?, disk_interface = ?, 
               cost_plan_id = ?, region_id = ?, ip4_count = ?, ip6_count = ?,
               disk_iops_read = ?, disk_iops_write = ?, disk_mbps_read = ?, disk_mbps_write = ?,
               network_mbps = ?, cpu_limit = ?, transfer_gb = ?
               WHERE id = ?"#,
        )
        .bind(&template.name)
        .bind(template.enabled)
        .bind(template.expires)
        .bind(template.cpu)
        .bind(&template.cpu_mfg)
        .bind(&template.cpu_arch)
        .bind(&template.cpu_features)
        .bind(template.memory)
        .bind(template.disk_size)
        .bind(template.disk_type)
        .bind(template.disk_interface)
        .bind(template.cost_plan_id)
        .bind(template.region_id)
        .bind(template.ip4_count)
        .bind(template.ip6_count)
        .bind(template.disk_iops_read)
        .bind(template.disk_iops_write)
        .bind(template.disk_mbps_read)
        .bind(template.disk_mbps_write)
        .bind(template.network_mbps)
        .bind(template.cpu_limit)
        .bind(template.transfer_gb)
        .bind(template.id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn delete_vm_template(&self, template_id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM vm_template WHERE id = ?")
            .bind(template_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn check_vm_template_usage(&self, template_id: u64) -> DbResult<i64> {
        let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM vm WHERE template_id = ?")
            .bind(template_id)
            .fetch_one(&self.db)
            .await?;
        Ok(count.0)
    }

    async fn admin_list_hosts_with_regions_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AdminVmHost>, u64)> {
        // Get total count (including disabled hosts)
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM vm_host h JOIN region hr ON h.region_id = hr.id WHERE h.deleted = 0",
        )
        .fetch_one(&self.db)
        .await?;

        // Get paginated results with region info and active VM count (including disabled hosts)
        let mut hosts: Vec<AdminVmHost> = sqlx::query_as(
            "SELECT h.*, 
                    hr.id as region_id, 
                    hr.name as region_name, 
                    hr.enabled as region_enabled, 
                    hr.company_id as region_company_id,
                    hr.country_code as region_country_code,
                    COALESCE(vm_counts.active_vm_count, 0) as active_vm_count
             FROM vm_host h 
             JOIN region hr ON h.region_id = hr.id 
             LEFT JOIN (
                 SELECT host_id, COUNT(*) as active_vm_count 
                 FROM vm 
                 WHERE deleted = 0 
                 GROUP BY host_id
             ) vm_counts ON h.id = vm_counts.host_id
             WHERE h.deleted = 0
             ORDER BY h.name 
             LIMIT ? OFFSET ?",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        // Fetch disk information for each host
        for host in &mut hosts {
            let disks: Vec<VmHostDisk> =
                sqlx::query_as("SELECT * FROM vm_host_disk WHERE host_id = ? ORDER BY name")
                    .bind(host.host.id)
                    .fetch_all(&self.db)
                    .await?;

            host.disks = disks;
        }

        Ok((hosts, total as u64))
    }

    async fn insert_custom_pricing(&self, pricing: &VmCustomPricing) -> DbResult<u64> {
        let query = r#"
             INSERT INTO vm_custom_pricing (name, enabled, created, expires, region_id, currency, rate_scale, cpu_mfg, cpu_arch, cpu_features, cpu_cost, memory_cost, ip4_cost, ip6_cost, min_cpu, max_cpu, min_memory, max_memory, min_ip4, max_ip4, min_ip6, max_ip6, disk_iops_read, disk_iops_write, disk_mbps_read, disk_mbps_write, network_mbps, cpu_limit, transfer_gb, min_transfer_gb, max_transfer_gb, transfer_cost_per_tb, min_network_mbps, max_network_mbps, network_cost_per_gbps, interval_amount, interval_type)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         "#;

        let result = sqlx::query(query)
            .bind(&pricing.name)
            .bind(pricing.enabled)
            .bind(pricing.created)
            .bind(pricing.expires)
            .bind(pricing.region_id)
            .bind(&pricing.currency)
            .bind(pricing.rate_scale)
            .bind(&pricing.cpu_mfg)
            .bind(&pricing.cpu_arch)
            .bind(&pricing.cpu_features)
            .bind(pricing.cpu_cost)
            .bind(pricing.memory_cost)
            .bind(pricing.ip4_cost)
            .bind(pricing.ip6_cost)
            .bind(pricing.min_cpu)
            .bind(pricing.max_cpu)
            .bind(pricing.min_memory)
            .bind(pricing.max_memory)
            .bind(pricing.min_ip4)
            .bind(pricing.max_ip4)
            .bind(pricing.min_ip6)
            .bind(pricing.max_ip6)
            .bind(pricing.disk_iops_read)
            .bind(pricing.disk_iops_write)
            .bind(pricing.disk_mbps_read)
            .bind(pricing.disk_mbps_write)
            .bind(pricing.network_mbps)
            .bind(pricing.cpu_limit)
            .bind(pricing.transfer_gb)
            .bind(pricing.min_transfer_gb)
            .bind(pricing.max_transfer_gb)
            .bind(pricing.transfer_cost_per_tb)
            .bind(pricing.min_network_mbps)
            .bind(pricing.max_network_mbps)
            .bind(pricing.network_cost_per_gbps)
            .bind(pricing.interval_amount)
            .bind(pricing.interval_type)
            .execute(&self.db)
            .await?;

        Ok(result.last_insert_id())
    }

    async fn update_custom_pricing(&self, pricing: &VmCustomPricing) -> DbResult<()> {
        let query = r#"
             UPDATE vm_custom_pricing 
             SET name = ?, enabled = ?, expires = ?, region_id = ?, currency = ?, rate_scale = ?,
                 cpu_mfg = ?, cpu_arch = ?, cpu_features = ?, cpu_cost = ?, memory_cost = ?, ip4_cost = ?, ip6_cost = ?, 
                 min_cpu = ?, max_cpu = ?, min_memory = ?, max_memory = ?,
                 min_ip4 = ?, max_ip4 = ?, min_ip6 = ?, max_ip6 = ?,
                 disk_iops_read = ?, disk_iops_write = ?, disk_mbps_read = ?, disk_mbps_write = ?,
                 network_mbps = ?, cpu_limit = ?, transfer_gb = ?,
                 min_transfer_gb = ?, max_transfer_gb = ?, transfer_cost_per_tb = ?,
                 min_network_mbps = ?, max_network_mbps = ?, network_cost_per_gbps = ?,
                 interval_amount = ?, interval_type = ?
             WHERE id = ?
         "#;

        let result = sqlx::query(query)
            .bind(&pricing.name)
            .bind(pricing.enabled)
            .bind(pricing.expires)
            .bind(pricing.region_id)
            .bind(&pricing.currency)
            .bind(pricing.rate_scale)
            .bind(&pricing.cpu_mfg)
            .bind(&pricing.cpu_arch)
            .bind(&pricing.cpu_features)
            .bind(pricing.cpu_cost)
            .bind(pricing.memory_cost)
            .bind(pricing.ip4_cost)
            .bind(pricing.ip6_cost)
            .bind(pricing.min_cpu)
            .bind(pricing.max_cpu)
            .bind(pricing.min_memory)
            .bind(pricing.max_memory)
            .bind(pricing.min_ip4)
            .bind(pricing.max_ip4)
            .bind(pricing.min_ip6)
            .bind(pricing.max_ip6)
            .bind(pricing.disk_iops_read)
            .bind(pricing.disk_iops_write)
            .bind(pricing.disk_mbps_read)
            .bind(pricing.disk_mbps_write)
            .bind(pricing.network_mbps)
            .bind(pricing.cpu_limit)
            .bind(pricing.transfer_gb)
            .bind(pricing.min_transfer_gb)
            .bind(pricing.max_transfer_gb)
            .bind(pricing.transfer_cost_per_tb)
            .bind(pricing.min_network_mbps)
            .bind(pricing.max_network_mbps)
            .bind(pricing.network_cost_per_gbps)
            .bind(pricing.interval_amount)
            .bind(pricing.interval_type)
            .bind(pricing.id)
            .execute(&self.db)
            .await?;

        if result.rows_affected() == 0 {
            return Err(DbError::Source(
                anyhow!("Custom pricing model not found").into_boxed_dyn_error(),
            ));
        }

        Ok(())
    }

    async fn delete_custom_pricing(&self, id: u64) -> DbResult<()> {
        let query = "DELETE FROM vm_custom_pricing WHERE id = ?";
        let result = sqlx::query(query).bind(id).execute(&self.db).await?;

        if result.rows_affected() == 0 {
            return Err(DbError::Source(
                anyhow!("Custom pricing model not found").into_boxed_dyn_error(),
            ));
        }

        Ok(())
    }

    async fn insert_custom_pricing_disk(&self, disk: &VmCustomPricingDisk) -> DbResult<u64> {
        let query = r#"
            INSERT INTO vm_custom_pricing_disk (pricing_id, kind, interface, cost, min_disk_size, max_disk_size)
            VALUES (?, ?, ?, ?, ?, ?)
        "#;

        let result = sqlx::query(query)
            .bind(disk.pricing_id)
            .bind(disk.kind as u16)
            .bind(disk.interface as u16)
            .bind(disk.cost)
            .bind(disk.min_disk_size)
            .bind(disk.max_disk_size)
            .execute(&self.db)
            .await?;

        Ok(result.last_insert_id())
    }

    async fn delete_custom_pricing_disks(&self, pricing_id: u64) -> DbResult<()> {
        let query = "DELETE FROM vm_custom_pricing_disk WHERE pricing_id = ?";
        sqlx::query(query)
            .bind(pricing_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn count_custom_templates_by_pricing(&self, pricing_id: u64) -> DbResult<u64> {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM vm_custom_template WHERE pricing_id = ?",
        )
        .bind(pricing_id)
        .fetch_one(&self.db)
        .await?;

        Ok(count as u64)
    }

    async fn list_custom_templates_by_pricing_paginated(
        &self,
        pricing_id: u64,
        limit: i64,
        offset: i64,
    ) -> DbResult<(Vec<VmCustomTemplate>, u64)> {
        let total = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM vm_custom_template WHERE pricing_id = ?",
        )
        .bind(pricing_id)
        .fetch_one(&self.db)
        .await?;

        let templates = sqlx::query_as::<_, VmCustomTemplate>(
            "SELECT * FROM vm_custom_template WHERE pricing_id = ? ORDER BY id LIMIT ? OFFSET ?",
        )
        .bind(pricing_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        Ok((templates, total as u64))
    }

    async fn delete_custom_template(&self, id: u64) -> DbResult<()> {
        let query = "DELETE FROM vm_custom_template WHERE id = ?";
        let result = sqlx::query(query).bind(id).execute(&self.db).await?;

        if result.rows_affected() == 0 {
            return Err(DbError::Source(
                anyhow!("Custom template not found").into_boxed_dyn_error(),
            ));
        }

        Ok(())
    }

    async fn list_vms_by_custom_template(&self, template_id: u64) -> DbResult<Vec<Vm>> {
        Ok(sqlx::query_as::<_, Vm>(
            "SELECT * FROM vm WHERE custom_template_id = ? AND deleted = false ORDER BY id",
        )
        .bind(template_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn count_vms_by_custom_template(&self, template_id: u64) -> DbResult<u64> {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM vm WHERE custom_template_id = ? AND deleted = false",
        )
        .bind(template_id)
        .fetch_one(&self.db)
        .await?;

        Ok(count as u64)
    }

    async fn admin_list_companies(&self, limit: u64, offset: u64) -> DbResult<(Vec<Company>, u64)> {
        let companies = sqlx::query_as::<_, Company>(
            "SELECT * FROM company ORDER BY created DESC LIMIT ? OFFSET ?",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        let total = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM company")
            .fetch_one(&self.db)
            .await?;

        Ok((companies, total as u64))
    }

    async fn admin_get_company(&self, company_id: u64) -> DbResult<Company> {
        Ok(
            sqlx::query_as::<_, Company>("SELECT * FROM company WHERE id = ?")
                .bind(company_id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn admin_create_company(&self, company: &Company) -> DbResult<u64> {
        let result = sqlx::query(
            r#"INSERT INTO company (name, address_1, address_2, city, state, country_code, tax_id, postcode, phone, email, created, base_currency, referral_rate, max_prepay_days, marketplace_rate, marketplace_node_fee)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), ?, ?, ?, ?, ?)"#,
        )
        .bind(&company.name)
        .bind(&company.address_1)
        .bind(&company.address_2)
        .bind(&company.city)
        .bind(&company.state)
        .bind(&company.country_code)
        .bind(&company.tax_id)
        .bind(&company.postcode)
        .bind(&company.phone)
        .bind(&company.email)
            .bind(&company.base_currency)
        .bind(company.referral_rate)
        .bind(company.max_prepay_days)
        .bind(company.marketplace_rate)
        .bind(company.marketplace_node_fee)
        .execute(&self.db)
        .await?;

        Ok(result.last_insert_id())
    }

    async fn admin_update_company(&self, company: &Company) -> DbResult<()> {
        sqlx::query(
            r#"UPDATE company SET 
               name = ?, address_1 = ?, address_2 = ?, city = ?, state = ?, 
               country_code = ?, tax_id = ?, postcode = ?, phone = ?, email = ?, base_currency = ?, referral_rate = ?, max_prepay_days = ?,
               marketplace_rate = ?, marketplace_node_fee = ?
               WHERE id = ?"#,
        )
        .bind(&company.name)
        .bind(&company.address_1)
        .bind(&company.address_2)
        .bind(&company.city)
        .bind(&company.state)
        .bind(&company.country_code)
        .bind(&company.tax_id)
        .bind(&company.postcode)
        .bind(&company.phone)
        .bind(&company.email)
        .bind(&company.base_currency)
        .bind(company.referral_rate)
        .bind(company.max_prepay_days)
        .bind(company.marketplace_rate)
        .bind(company.marketplace_node_fee)
        .bind(company.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn admin_delete_company(&self, company_id: u64) -> DbResult<()> {
        // Check if company has any regions assigned
        let region_count = self.admin_count_company_regions(company_id).await?;
        if region_count > 0 {
            return Err(DbError::Source(
                anyhow!(
                    "Cannot delete company with {} assigned regions",
                    region_count
                )
                .into_boxed_dyn_error(),
            ));
        }

        sqlx::query("DELETE FROM company WHERE id = ?")
            .bind(company_id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn admin_count_company_regions(&self, company_id: u64) -> DbResult<u64> {
        let count =
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM region WHERE company_id = ?")
                .bind(company_id)
                .fetch_one(&self.db)
                .await?;

        Ok(count as u64)
    }

    async fn admin_list_subscription_renewal_outlook(
        &self,
        start: chrono::DateTime<chrono::Utc>,
        end: chrono::DateTime<chrono::Utc>,
        company_id: u64,
        region_id: Option<u64>,
    ) -> DbResult<Vec<crate::SubscriptionRenewalOutlook>> {
        // Company attribution mirrors `admin_get_payments_with_company_info`:
        // the VM's region owns the subscription when there is a VM, otherwise
        // the subscription's own company.
        let mut query = QueryBuilder::new(
            "SELECT s.id as subscription_id, s.user_id, s.expires,
                    s.auto_renewal_enabled, s.is_active, s.is_setup,
                    EXISTS (SELECT 1 FROM user_payment_method upm
                            WHERE upm.user_id = s.user_id AND upm.enabled = true)
                        as has_payment_method,
                    c.id as company_id,
                    vhr.id as region_id
             FROM subscription s
             LEFT JOIN subscription_line_item sli ON sli.subscription_id = s.id
                 AND sli.subscription_type = 3
             LEFT JOIN vm v ON v.subscription_line_item_id = sli.id AND v.deleted = false
             LEFT JOIN vm_host vh ON v.host_id = vh.id
             LEFT JOIN region vhr ON vh.region_id = vhr.id
             JOIN company c ON (CASE WHEN vhr.company_id IS NOT NULL
                                     THEN vhr.company_id
                                     ELSE s.company_id END) = c.id
             WHERE s.expires >= ",
        );
        query.push_bind(start);
        query.push(" AND s.expires < ");
        query.push_bind(end);
        query.push(" AND c.id = ");
        query.push_bind(company_id);
        if let Some(rid) = region_id {
            query.push(" AND vhr.id = ");
            query.push_bind(rid);
        }
        query.push(" ORDER BY s.expires");

        Ok(query
            .build_query_as::<crate::SubscriptionRenewalOutlook>()
            .fetch_all(&self.db)
            .await?)
    }

    async fn admin_list_subscription_cohorts(
        &self,
        start: chrono::DateTime<chrono::Utc>,
        end: chrono::DateTime<chrono::Utc>,
        company_id: u64,
        region_id: Option<u64>,
    ) -> DbResult<Vec<crate::SubscriptionCohortRow>> {
        let mut query = QueryBuilder::new(
            "SELECT s.id as subscription_id, s.created, s.expires, vhr.id as region_id
             FROM subscription s
             LEFT JOIN subscription_line_item sli ON sli.subscription_id = s.id
                 AND sli.subscription_type = 3
             LEFT JOIN vm v ON v.subscription_line_item_id = sli.id
             LEFT JOIN vm_host vh ON v.host_id = vh.id
             LEFT JOIN region vhr ON vh.region_id = vhr.id
             JOIN company c ON (CASE WHEN vhr.company_id IS NOT NULL
                                     THEN vhr.company_id
                                     ELSE s.company_id END) = c.id
             WHERE s.expires IS NOT NULL
               AND s.is_setup = true
               AND s.created >= ",
        );
        query.push_bind(start);
        query.push(" AND s.created < ");
        query.push_bind(end);
        query.push(" AND c.id = ");
        query.push_bind(company_id);
        if let Some(rid) = region_id {
            query.push(" AND vhr.id = ");
            query.push_bind(rid);
        }
        query.push(" ORDER BY s.created");

        Ok(query
            .build_query_as::<crate::SubscriptionCohortRow>()
            .fetch_all(&self.db)
            .await?)
    }

    async fn admin_get_payments_with_company_info(
        &self,
        start_date: chrono::DateTime<chrono::Utc>,
        end_date: chrono::DateTime<chrono::Utc>,
        company_id: u64,
        currency: Option<&str>,
        payment_methods: &[PaymentMethod],
    ) -> DbResult<Vec<SubscriptionPaymentWithCompany>> {
        let mut query = QueryBuilder::new(
            "SELECT sp.*,
             c.id as company_id, c.name as company_name, c.base_currency as company_base_currency,
             v.id as vm_id,
             vh.id as host_id, vh.name as host_name,
             vhr.id as region_id, vhr.name as region_name,
             u.country_code as user_country_code,
             u.geo_country_code as user_geo_country_code,
             u.billing_tax_id as user_billing_tax_id
             FROM subscription_payment sp
             JOIN subscription s ON sp.subscription_id = s.id
             LEFT JOIN users u ON u.id = sp.user_id
             LEFT JOIN subscription_line_item sli ON sli.subscription_id = s.id
                 AND sli.subscription_type = 3
             LEFT JOIN vm v ON v.subscription_line_item_id = sli.id
             LEFT JOIN vm_host vh ON v.host_id = vh.id
             LEFT JOIN region vhr ON vh.region_id = vhr.id
             JOIN company c ON (CASE WHEN vhr.company_id IS NOT NULL
                                     THEN vhr.company_id
                                     ELSE s.company_id END) = c.id
             WHERE sp.created >= ",
        );
        query.push_bind(start_date);
        query.push(" AND sp.created < ");
        query.push_bind(end_date);
        query.push(" AND sp.is_paid = true AND c.id = ");
        query.push_bind(company_id);

        if let Some(currency) = currency {
            query.push(" AND sp.currency = ");
            query.push_bind(currency);
        }

        if !payment_methods.is_empty() {
            query.push(" AND sp.payment_method IN (");
            let mut methods = query.separated(", ");
            for method in payment_methods {
                methods.push_bind(*method as u16);
            }
            query.push(")");
        }

        query.push(" ORDER BY sp.created");

        Ok(query
            .build_query_as::<SubscriptionPaymentWithCompany>()
            .fetch_all(&self.db)
            .await?)
    }

    async fn admin_get_referral_usage_by_date_range(
        &self,
        start_date: chrono::DateTime<chrono::Utc>,
        end_date: chrono::DateTime<chrono::Utc>,
        company_id: u64,
        ref_code: Option<&str>,
    ) -> DbResult<Vec<ReferralCostUsage>> {
        let mut query = format!(
            "{REFERRAL_USAGE_SELECT} {REFERRAL_USAGE_FROM}
               AND v.ref_code IS NOT NULL
               AND sp.created >= ?
               AND sp.created <= ?
               AND c.id = ?"
        );

        if ref_code.is_some() {
            query.push_str(" AND v.ref_code = ?");
        }

        query.push_str(" ORDER BY sp.created DESC");

        let mut db_query = sqlx::query_as(&query)
            .bind(start_date)
            .bind(end_date)
            .bind(company_id);

        if let Some(code) = ref_code {
            db_query = db_query.bind(code);
        }

        Ok(db_query.fetch_all(&self.db).await?)
    }

    async fn admin_list_referrals(
        &self,
        limit: u64,
        offset: u64,
        search: Option<&str>,
    ) -> DbResult<(Vec<Referral>, u64)> {
        // A 64-char hex search term is treated as a user pubkey (matched via
        // SQL HEX() so the DB layer needs no hex dependency); otherwise the term
        // is matched against the referral code as a substring.
        let pubkey_hex = search
            .map(str::trim)
            .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()));
        let code_like = match (pubkey_hex, search) {
            (None, Some(s)) if !s.trim().is_empty() => Some(format!("%{}%", s.trim())),
            _ => None,
        };

        let where_clause = if pubkey_hex.is_some() {
            "WHERE r.user_id = (SELECT id FROM users WHERE HEX(pubkey) = ?)"
        } else if code_like.is_some() {
            "WHERE r.code LIKE ?"
        } else {
            ""
        };

        let list_sql = format!(
            "SELECT r.* FROM referral r {where_clause} ORDER BY r.created DESC LIMIT ? OFFSET ?"
        );
        let count_sql = format!("SELECT COUNT(*) FROM referral r {where_clause}");

        let mut list_q = sqlx::query_as::<_, Referral>(&list_sql);
        let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
        if let Some(pk) = pubkey_hex {
            let up = pk.to_uppercase();
            list_q = list_q.bind(up.clone());
            count_q = count_q.bind(up);
        } else if let Some(like) = &code_like {
            list_q = list_q.bind(like.clone());
            count_q = count_q.bind(like.clone());
        }
        let rows = list_q.bind(limit).bind(offset).fetch_all(&self.db).await?;
        let total = count_q.fetch_one(&self.db).await? as u64;
        Ok((rows, total))
    }

    async fn admin_get_referral(&self, referral_id: u64) -> DbResult<Referral> {
        Ok(sqlx::query_as("SELECT * FROM referral WHERE id = ?")
            .bind(referral_id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn admin_set_referral_auto_payout(
        &self,
        referral_id: u64,
        approved: bool,
    ) -> DbResult<()> {
        sqlx::query("UPDATE referral SET auto_payout_approved = ? WHERE id = ?")
            .bind(approved)
            .bind(referral_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn admin_remove_referred_vm(&self, code: &str, vm_id: u64) -> DbResult<bool> {
        let res = sqlx::query("UPDATE vm SET ref_code = NULL WHERE id = ? AND ref_code = ?")
            .bind(vm_id)
            .bind(code)
            .execute(&self.db)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn admin_list_ip_ranges(
        &self,
        limit: u64,
        offset: u64,
        region_id: Option<u64>,
    ) -> DbResult<(Vec<IpRange>, u64)> {
        let (ip_ranges, total) = if let Some(region_id) = region_id {
            // Filter by region
            let ip_ranges = sqlx::query_as::<_, IpRange>(
                "SELECT * FROM ip_range WHERE region_id = ? ORDER BY cidr LIMIT ? OFFSET ?",
            )
            .bind(region_id)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db)
            .await?;

            let total =
                sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM ip_range WHERE region_id = ?")
                    .bind(region_id)
                    .fetch_one(&self.db)
                    .await?;

            (ip_ranges, total)
        } else {
            // Get all IP ranges
            let ip_ranges = sqlx::query_as::<_, IpRange>(
                "SELECT * FROM ip_range ORDER BY cidr LIMIT ? OFFSET ?",
            )
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db)
            .await?;

            let total = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM ip_range")
                .fetch_one(&self.db)
                .await?;

            (ip_ranges, total)
        };

        Ok((ip_ranges, total as u64))
    }

    async fn admin_get_ip_range(&self, ip_range_id: u64) -> DbResult<IpRange> {
        Ok(
            sqlx::query_as::<_, IpRange>("SELECT * FROM ip_range WHERE id = ?")
                .bind(ip_range_id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn admin_create_ip_range(&self, ip_range: &IpRange) -> DbResult<u64> {
        let result = sqlx::query(
            r#"INSERT INTO ip_range (cidr, gateway, enabled, region_id, reverse_zone_id, access_policy_id, allocation_mode, use_full_range, forward_dns_server_id, reverse_dns_server_id, forward_zone_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind(&ip_range.cidr)
        .bind(&ip_range.gateway)
        .bind(ip_range.enabled)
        .bind(ip_range.region_id)
        .bind(&ip_range.reverse_zone_id)
        .bind(ip_range.access_policy_id)
        .bind(ip_range.allocation_mode as u16)
        .bind(ip_range.use_full_range)
        .bind(ip_range.forward_dns_server_id)
        .bind(ip_range.reverse_dns_server_id)
        .bind(&ip_range.forward_zone_id)
        .execute(&self.db)
        .await?;

        Ok(result.last_insert_id())
    }

    async fn admin_update_ip_range(&self, ip_range: &IpRange) -> DbResult<()> {
        sqlx::query(
            r#"UPDATE ip_range SET 
               cidr = ?, gateway = ?, enabled = ?, region_id = ?, 
               reverse_zone_id = ?, access_policy_id = ?, allocation_mode = ?, use_full_range = ?,
               forward_dns_server_id = ?, reverse_dns_server_id = ?, forward_zone_id = ?
               WHERE id = ?"#,
        )
        .bind(&ip_range.cidr)
        .bind(&ip_range.gateway)
        .bind(ip_range.enabled)
        .bind(ip_range.region_id)
        .bind(&ip_range.reverse_zone_id)
        .bind(ip_range.access_policy_id)
        .bind(ip_range.allocation_mode as u16)
        .bind(ip_range.use_full_range)
        .bind(ip_range.forward_dns_server_id)
        .bind(ip_range.reverse_dns_server_id)
        .bind(&ip_range.forward_zone_id)
        .bind(ip_range.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn admin_delete_ip_range(&self, ip_range_id: u64) -> DbResult<()> {
        // Check if IP range has any assignments
        let assignment_count = self.admin_count_ip_range_assignments(ip_range_id).await?;
        if assignment_count > 0 {
            return Err(DbError::Source(
                anyhow!(
                    "Cannot delete IP range with {} active IP assignments",
                    assignment_count
                )
                .into_boxed_dyn_error(),
            ));
        }

        sqlx::query("DELETE FROM ip_range WHERE id = ?")
            .bind(ip_range_id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn admin_count_ip_range_assignments(&self, ip_range_id: u64) -> DbResult<u64> {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM vm_ip_assignment WHERE ip_range_id = ? AND deleted = false",
        )
        .bind(ip_range_id)
        .fetch_one(&self.db)
        .await?;

        Ok(count as u64)
    }

    async fn admin_list_access_policies(&self) -> DbResult<Vec<AccessPolicy>> {
        Ok(
            sqlx::query_as::<_, AccessPolicy>("SELECT * FROM access_policy ORDER BY name")
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn admin_list_access_policies_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AccessPolicy>, u64)> {
        let access_policies = sqlx::query_as::<_, AccessPolicy>(
            "SELECT * FROM access_policy ORDER BY name LIMIT ? OFFSET ?",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        let total = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM access_policy")
            .fetch_one(&self.db)
            .await?;

        Ok((access_policies, total as u64))
    }

    async fn admin_get_access_policy(&self, access_policy_id: u64) -> DbResult<AccessPolicy> {
        Ok(
            sqlx::query_as::<_, AccessPolicy>("SELECT * FROM access_policy WHERE id = ?")
                .bind(access_policy_id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn admin_create_access_policy(&self, access_policy: &AccessPolicy) -> DbResult<u64> {
        let result = sqlx::query(
            r#"INSERT INTO access_policy (name, kind, router_id, interface)
               VALUES (?, ?, ?, ?)"#,
        )
        .bind(&access_policy.name)
        .bind(access_policy.kind as u16)
        .bind(access_policy.router_id)
        .bind(&access_policy.interface)
        .execute(&self.db)
        .await?;

        Ok(result.last_insert_id())
    }

    async fn admin_update_access_policy(&self, access_policy: &AccessPolicy) -> DbResult<()> {
        sqlx::query(
            r#"UPDATE access_policy SET 
               name = ?, kind = ?, router_id = ?, interface = ?
               WHERE id = ?"#,
        )
        .bind(&access_policy.name)
        .bind(access_policy.kind as u16)
        .bind(access_policy.router_id)
        .bind(&access_policy.interface)
        .bind(access_policy.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn admin_delete_access_policy(&self, access_policy_id: u64) -> DbResult<()> {
        // Check if access policy is used by any IP ranges
        let usage_count = self
            .admin_count_access_policy_ip_ranges(access_policy_id)
            .await?;
        if usage_count > 0 {
            return Err(DbError::Source(
                anyhow!(
                    "Cannot delete access policy used by {} IP ranges",
                    usage_count
                )
                .into_boxed_dyn_error(),
            ));
        }

        sqlx::query("DELETE FROM access_policy WHERE id = ?")
            .bind(access_policy_id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn admin_count_access_policy_ip_ranges(&self, access_policy_id: u64) -> DbResult<u64> {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM ip_range WHERE access_policy_id = ?",
        )
        .bind(access_policy_id)
        .fetch_one(&self.db)
        .await?;

        Ok(count as u64)
    }

    async fn admin_list_routers(&self) -> DbResult<Vec<Router>> {
        Ok(
            sqlx::query_as::<_, Router>("SELECT * FROM router ORDER BY name")
                .fetch_all(&self.db)
                .await?,
        )
    }

    async fn admin_list_routers_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<Router>, u64)> {
        let routers =
            sqlx::query_as::<_, Router>("SELECT * FROM router ORDER BY name LIMIT ? OFFSET ?")
                .bind(limit)
                .bind(offset)
                .fetch_all(&self.db)
                .await?;

        let total: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM router")
            .fetch_one(&self.db)
            .await?;

        Ok((routers, total.0 as u64))
    }

    async fn admin_get_router(&self, router_id: u64) -> DbResult<Router> {
        Ok(
            sqlx::query_as::<_, Router>("SELECT * FROM router WHERE id = ?")
                .bind(router_id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn admin_create_router(&self, router: &Router) -> DbResult<u64> {
        let result = sqlx::query(
            "INSERT INTO router (name, enabled, kind, url, token) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&router.name)
        .bind(router.enabled)
        .bind(router.kind.clone())
        .bind(&router.url)
        .bind(&router.token)
        .execute(&self.db)
        .await?;

        Ok(result.last_insert_id())
    }

    async fn admin_update_router(&self, router: &Router) -> DbResult<()> {
        sqlx::query(
            "UPDATE router SET name = ?, enabled = ?, kind = ?, url = ?, token = ? WHERE id = ?",
        )
        .bind(&router.name)
        .bind(router.enabled)
        .bind(router.kind.clone())
        .bind(&router.url)
        .bind(&router.token)
        .bind(router.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn admin_delete_router(&self, router_id: u64) -> DbResult<()> {
        // Check if router is used by any access policies
        let count: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM access_policy WHERE router_id = ?")
                .bind(router_id)
                .fetch_one(&self.db)
                .await?;

        if count.0 > 0 {
            return Err(DbError::Source(
                anyhow!(
                    "Cannot delete router: {} access policies are using this router",
                    count.0
                )
                .into_boxed_dyn_error(),
            ));
        }

        sqlx::query("DELETE FROM router WHERE id = ?")
            .bind(router_id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn admin_count_router_access_policies(&self, router_id: u64) -> DbResult<u64> {
        let count: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM access_policy WHERE router_id = ?")
                .bind(router_id)
                .fetch_one(&self.db)
                .await?;

        Ok(count.0 as u64)
    }

    async fn admin_list_vms_filtered(
        &self,
        limit: u64,
        offset: u64,
        user_id: Option<u64>,
        host_id: Option<u64>,
        pubkey: Option<&str>,
        region_id: Option<u64>,
        include_deleted: Option<bool>,
    ) -> DbResult<(Vec<crate::Vm>, u64)> {
        // Resolve user_id from pubkey if provided
        let resolved_user_id = if let Some(pk) = pubkey {
            // Use SQL UNHEX to decode the pubkey and find the user
            let user_result: Result<(u64,), _> =
                sqlx::query_as("SELECT id FROM users WHERE pubkey = UNHEX(?)")
                    .bind(pk)
                    .fetch_one(&self.db)
                    .await;

            match user_result {
                Ok((user_id,)) => Some(user_id),
                Err(_) => return Ok((vec![], 0)), // No user found, return empty
            }
        } else {
            user_id
        };

        // Build queries using query builder
        let base_from = "vm v LEFT JOIN vm_host h ON v.host_id = h.id";

        // Start with the base query
        let mut count_query = sqlx::QueryBuilder::new("SELECT COUNT(*) FROM ");
        count_query.push(base_from);

        let mut data_query = sqlx::QueryBuilder::new("SELECT v.* FROM ");
        data_query.push(base_from);

        // Add WHERE conditions
        let mut has_conditions = false;

        if let Some(uid) = resolved_user_id {
            if !has_conditions {
                count_query.push(" WHERE ");
                data_query.push(" WHERE ");
                has_conditions = true;
            } else {
                count_query.push(" AND ");
                data_query.push(" AND ");
            }
            count_query.push("v.user_id = ").push_bind(uid);
            data_query.push("v.user_id = ").push_bind(uid);
        }

        if let Some(hid) = host_id {
            if !has_conditions {
                count_query.push(" WHERE ");
                data_query.push(" WHERE ");
                has_conditions = true;
            } else {
                count_query.push(" AND ");
                data_query.push(" AND ");
            }
            count_query.push("v.host_id = ").push_bind(hid);
            data_query.push("v.host_id = ").push_bind(hid);
        }

        if let Some(rid) = region_id {
            if !has_conditions {
                count_query.push(" WHERE ");
                data_query.push(" WHERE ");
                has_conditions = true;
            } else {
                count_query.push(" AND ");
                data_query.push(" AND ");
            }
            count_query.push("h.region_id = ").push_bind(rid);
            data_query.push("h.region_id = ").push_bind(rid);
        }

        // Handle deleted filter
        match include_deleted {
            Some(false) | None => {
                // Exclude deleted VMs (default behavior or explicitly requested)
                if !has_conditions {
                    count_query.push(" WHERE ");
                    data_query.push(" WHERE ");
                } else {
                    count_query.push(" AND ");
                    data_query.push(" AND ");
                }
                count_query.push("v.deleted = FALSE");
                data_query.push("v.deleted = FALSE");
            }
            Some(true) => {
                // Include both deleted and non-deleted VMs - no additional filter needed
            }
        }

        // Execute count query
        let total: i64 = count_query.build_query_scalar().fetch_one(&self.db).await?;

        // Add ordering and pagination to data query
        data_query
            .push(" ORDER BY v.id DESC LIMIT ")
            .push_bind(limit)
            .push(" OFFSET ")
            .push_bind(offset);

        // Execute data query
        let vms: Vec<Vm> = data_query.build_query_as().fetch_all(&self.db).await?;

        Ok((vms, total as u64))
    }

    async fn get_user_by_pubkey(&self, pubkey: &[u8]) -> DbResult<crate::User> {
        Ok(sqlx::query_as("SELECT * FROM users WHERE pubkey = ?")
            .bind(pubkey)
            .fetch_one(&self.db)
            .await?)
    }

    async fn admin_list_swap_order_clients(
        &self,
        limit: u64,
        offset: u64,
        user_id: Option<u64>,
        order_id: Option<&str>,
    ) -> DbResult<(Vec<SwapOrderClient>, u64)> {
        let filter = "from swap_order_client where (? is null or user_id = ?) and (? is null or order_id = ?)";
        let rows = sqlx::query_as(&format!(
            "select * {filter} order by created desc, id desc limit ? offset ?"
        ))
        .bind(user_id)
        .bind(user_id)
        .bind(order_id)
        .bind(order_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;
        let total: i64 = sqlx::query_scalar(&format!("select count(*) {filter}"))
            .bind(user_id)
            .bind(user_id)
            .bind(order_id)
            .bind(order_id)
            .fetch_one(&self.db)
            .await?;
        Ok((rows, total as u64))
    }

    async fn admin_list_vm_ip_assignments(
        &self,
        limit: u64,
        offset: u64,
        vm_id: Option<u64>,
        ip_range_id: Option<u64>,
        ip: Option<&str>,
        include_deleted: Option<bool>,
    ) -> DbResult<(Vec<VmIpAssignment>, u64)> {
        let mut count_query = QueryBuilder::new("SELECT COUNT(*) FROM vm_ip_assignment");
        let mut data_query = QueryBuilder::new("SELECT * FROM vm_ip_assignment");

        let mut has_conditions = false;

        // Apply filters
        if let Some(vm_id) = vm_id {
            if !has_conditions {
                count_query.push(" WHERE ");
                data_query.push(" WHERE ");
                has_conditions = true;
            } else {
                count_query.push(" AND ");
                data_query.push(" AND ");
            }
            count_query.push("vm_id = ").push_bind(vm_id);
            data_query.push("vm_id = ").push_bind(vm_id);
        }

        if let Some(ip_range_id) = ip_range_id {
            if !has_conditions {
                count_query.push(" WHERE ");
                data_query.push(" WHERE ");
                has_conditions = true;
            } else {
                count_query.push(" AND ");
                data_query.push(" AND ");
            }
            count_query.push("ip_range_id = ").push_bind(ip_range_id);
            data_query.push("ip_range_id = ").push_bind(ip_range_id);
        }

        if let Some(ip) = ip {
            if !has_conditions {
                count_query.push(" WHERE ");
                data_query.push(" WHERE ");
                has_conditions = true;
            } else {
                count_query.push(" AND ");
                data_query.push(" AND ");
            }
            count_query.push("ip = ").push_bind(ip);
            data_query.push("ip = ").push_bind(ip);
        }

        // Handle deleted filter
        match include_deleted {
            Some(false) | None => {
                // Exclude deleted assignments (default behavior)
                if !has_conditions {
                    count_query.push(" WHERE ");
                    data_query.push(" WHERE ");
                } else {
                    count_query.push(" AND ");
                    data_query.push(" AND ");
                }
                count_query.push("deleted = FALSE");
                data_query.push("deleted = FALSE");
            }
            Some(true) => {
                // Include both deleted and non-deleted assignments
            }
        }

        // Execute count query
        let total: i64 = count_query.build_query_scalar().fetch_one(&self.db).await?;

        // Add ordering and pagination to data query
        data_query
            .push(" ORDER BY id DESC LIMIT ")
            .push_bind(limit)
            .push(" OFFSET ")
            .push_bind(offset);

        // Execute data query
        let assignments: Vec<VmIpAssignment> =
            data_query.build_query_as().fetch_all(&self.db).await?;

        Ok((assignments, total as u64))
    }

    async fn admin_get_vm_ip_assignment(&self, assignment_id: u64) -> DbResult<VmIpAssignment> {
        Ok(
            sqlx::query_as::<_, VmIpAssignment>("SELECT * FROM vm_ip_assignment WHERE id = ?")
                .bind(assignment_id)
                .fetch_one(&self.db)
                .await?,
        )
    }

    async fn admin_create_vm_ip_assignment(&self, assignment: &VmIpAssignment) -> DbResult<u64> {
        // Check if IP already exists and is not deleted
        if let Ok(_existing) = sqlx::query_as::<_, VmIpAssignment>(
            "SELECT * FROM vm_ip_assignment WHERE ip = ? AND deleted = FALSE",
        )
        .bind(&assignment.ip)
        .fetch_one(&self.db)
        .await
        {
            return Err(DbError::Source(
                anyhow!("IP address {} is already assigned", assignment.ip).into_boxed_dyn_error(),
            ));
        }

        let result = sqlx::query(
            "INSERT INTO vm_ip_assignment (vm_id, ip_range_id, ip, deleted, arp_ref, dns_forward, dns_forward_ref, dns_reverse, dns_reverse_ref) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(assignment.vm_id)
        .bind(assignment.ip_range_id)
        .bind(&assignment.ip)
        .bind(assignment.deleted)
        .bind(&assignment.arp_ref)
        .bind(&assignment.dns_forward)
        .bind(&assignment.dns_forward_ref)
        .bind(&assignment.dns_reverse)
        .bind(&assignment.dns_reverse_ref)
        .execute(&self.db)
        .await?;

        Ok(result.last_insert_id())
    }

    async fn admin_update_vm_ip_assignment(&self, assignment: &VmIpAssignment) -> DbResult<()> {
        // Check if IP already exists for a different assignment
        if let Ok(existing) = sqlx::query_as::<_, VmIpAssignment>(
            "SELECT * FROM vm_ip_assignment WHERE ip = ? AND deleted = FALSE AND id != ?",
        )
        .bind(&assignment.ip)
        .bind(assignment.id)
        .fetch_one(&self.db)
        .await
        {
            return Err(DbError::Source(
                anyhow!(
                    "IP address {} is already assigned to assignment {}",
                    assignment.ip,
                    existing.id
                )
                .into_boxed_dyn_error(),
            ));
        }

        sqlx::query(
            "UPDATE vm_ip_assignment SET vm_id = ?, ip_range_id = ?, ip = ?, arp_ref = ?, dns_forward = ?, dns_forward_ref = ?, dns_reverse = ?, dns_reverse_ref = ? WHERE id = ?"
        )
        .bind(assignment.vm_id)
        .bind(assignment.ip_range_id)
        .bind(&assignment.ip)
        .bind(&assignment.arp_ref)
        .bind(&assignment.dns_forward)
        .bind(&assignment.dns_forward_ref)
        .bind(&assignment.dns_reverse)
        .bind(&assignment.dns_reverse_ref)
        .bind(assignment.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn admin_delete_vm_ip_assignment(&self, assignment_id: u64) -> DbResult<()> {
        sqlx::query("UPDATE vm_ip_assignment SET deleted = TRUE WHERE id = ?")
            .bind(assignment_id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn admin_list_resource_costs(
        &self,
        limit: u64,
        offset: u64,
        resource_type: Option<crate::CostResourceType>,
        resource_id: Option<u64>,
    ) -> DbResult<(Vec<crate::ResourceCost>, u64)> {
        let rows = sqlx::query_as::<_, crate::ResourceCost>(
            "SELECT * FROM resource_cost \
             WHERE (? IS NULL OR resource_type = ?) \
               AND (? IS NULL OR resource_id = ?) \
             ORDER BY id DESC LIMIT ? OFFSET ?",
        )
        .bind(resource_type)
        .bind(resource_type)
        .bind(resource_id)
        .bind(resource_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        let total: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM resource_cost \
             WHERE (? IS NULL OR resource_type = ?) \
               AND (? IS NULL OR resource_id = ?)",
        )
        .bind(resource_type)
        .bind(resource_type)
        .bind(resource_id)
        .bind(resource_id)
        .fetch_one(&self.db)
        .await?;

        Ok((rows, total.0 as u64))
    }

    async fn admin_list_resource_costs_for(
        &self,
        resource_type: crate::CostResourceType,
        resource_id: u64,
    ) -> DbResult<Vec<crate::ResourceCost>> {
        Ok(sqlx::query_as::<_, crate::ResourceCost>(
            "SELECT * FROM resource_cost WHERE resource_type = ? AND resource_id = ? ORDER BY id DESC",
        )
        .bind(resource_type)
        .bind(resource_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn admin_get_resource_cost(&self, id: u64) -> DbResult<crate::ResourceCost> {
        Ok(sqlx::query_as("SELECT * FROM resource_cost WHERE id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await?)
    }

    async fn admin_create_resource_cost(&self, cost: &crate::ResourceCost) -> DbResult<u64> {
        let result = sqlx::query(
            "INSERT INTO resource_cost \
             (resource_type, resource_id, label, cost_type, amount, currency, \
              interval_amount, interval_type, billing_start, billing_end, depreciation_months) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(cost.resource_type)
        .bind(cost.resource_id)
        .bind(&cost.label)
        .bind(cost.cost_type)
        .bind(cost.amount)
        .bind(&cost.currency)
        .bind(cost.interval_amount)
        .bind(cost.interval_type)
        .bind(cost.billing_start)
        .bind(cost.billing_end)
        .bind(cost.depreciation_months)
        .execute(&self.db)
        .await?;

        Ok(result.last_insert_id())
    }

    async fn admin_update_resource_cost(&self, cost: &crate::ResourceCost) -> DbResult<()> {
        sqlx::query(
            "UPDATE resource_cost SET \
             resource_type = ?, resource_id = ?, label = ?, cost_type = ?, amount = ?, currency = ?, \
             interval_amount = ?, interval_type = ?, billing_start = ?, billing_end = ?, \
             depreciation_months = ? \
             WHERE id = ?",
        )
        .bind(cost.resource_type)
        .bind(cost.resource_id)
        .bind(&cost.label)
        .bind(cost.cost_type)
        .bind(cost.amount)
        .bind(&cost.currency)
        .bind(cost.interval_amount)
        .bind(cost.interval_type)
        .bind(cost.billing_start)
        .bind(cost.billing_end)
        .bind(cost.depreciation_months)
        .bind(cost.id)
        .execute(&self.db)
        .await?;

        Ok(())
    }

    async fn admin_delete_resource_cost(&self, id: u64) -> DbResult<()> {
        sqlx::query("DELETE FROM resource_cost WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    async fn admin_list_resource_costs_active_between(
        &self,
        start: chrono::DateTime<chrono::Utc>,
        end: chrono::DateTime<chrono::Utc>,
    ) -> DbResult<Vec<crate::ResourceCost>> {
        // cost_type: 0 = recurring, 1 = one_time
        //
        // One-time costs are matched on `billing_start <= end` only (no lower
        // bound): a depreciating asset bought before the window still charges
        // depreciation inside it, and the caller decides what falls in range.
        Ok(sqlx::query_as::<_, crate::ResourceCost>(
            "SELECT * FROM resource_cost WHERE \
             (cost_type = 0 \
                AND (billing_start IS NULL OR billing_start <= ?) \
                AND (billing_end IS NULL OR billing_end >= ?)) \
             OR (cost_type = 1 \
                AND billing_start IS NOT NULL \
                AND billing_start <= ?) \
             ORDER BY id",
        )
        .bind(end)
        .bind(start)
        .bind(end)
        .fetch_all(&self.db)
        .await?)
    }

    async fn admin_list_vms_created_since(
        &self,
        since: DateTime<Utc>,
        limit: u64,
    ) -> DbResult<(Vec<Vm>, u64)> {
        self.fetch_recent(
            "v.*",
            "FROM vm v \
             JOIN subscription_line_item sli ON sli.id = v.subscription_line_item_id \
             JOIN subscription s ON s.id = sli.subscription_id \
             WHERE s.is_setup = 1 AND s.created >= ?",
            "s.created DESC, v.id DESC",
            &[since],
            limit,
        )
        .await
    }

    async fn admin_list_vms_deleted_since(
        &self,
        since: DateTime<Utc>,
        limit: u64,
    ) -> DbResult<(Vec<crate::DeletedVm>, u64)> {
        self.fetch_recent(
            "v.*, d.deleted_at, \
             (SELECT h.description FROM vm_history h \
              WHERE h.vm_id = v.id AND h.action_type = 4 \
              ORDER BY h.timestamp DESC, h.id DESC LIMIT 1) AS delete_reason",
            "FROM vm v \
             JOIN (SELECT vm_id, MAX(timestamp) AS deleted_at FROM vm_history \
                   WHERE action_type = 4 AND timestamp >= ? GROUP BY vm_id) d ON d.vm_id = v.id \
             JOIN subscription_line_item sli ON sli.id = v.subscription_line_item_id \
             JOIN subscription s ON s.id = sli.subscription_id \
             WHERE v.deleted = 1 AND s.is_setup = 1",
            "d.deleted_at DESC, v.id DESC",
            &[since],
            limit,
        )
        .await
    }

    async fn admin_list_vms_expiring_between(
        &self,
        from: DateTime<Utc>,
        until: DateTime<Utc>,
        limit: u64,
    ) -> DbResult<(Vec<Vm>, u64)> {
        self.fetch_recent(
            "v.*",
            "FROM vm v \
             JOIN subscription_line_item sli ON sli.id = v.subscription_line_item_id \
             JOIN subscription s ON s.id = sli.subscription_id \
             WHERE v.deleted = 0 AND s.is_setup = 1 AND s.expires >= ? AND s.expires < ?",
            "s.expires ASC, v.id ASC",
            &[from, until],
            limit,
        )
        .await
    }

    async fn admin_list_users_created_since(
        &self,
        since: DateTime<Utc>,
        limit: u64,
    ) -> DbResult<(Vec<User>, u64)> {
        self.fetch_recent(
            "*",
            "FROM users WHERE created >= ?",
            "created DESC, id DESC",
            &[since],
            limit,
        )
        .await
    }

    async fn admin_list_vpn_subscriptions_created_since(
        &self,
        since: DateTime<Utc>,
        limit: u64,
    ) -> DbResult<(Vec<VpnSubscription>, u64)> {
        self.fetch_recent(
            "p.*",
            "FROM vpn_subscription p \
             JOIN subscription_line_item sli ON sli.id = p.subscription_line_item_id \
             JOIN subscription s ON s.id = sli.subscription_id \
             WHERE s.is_setup = 1 AND p.created >= ?",
            "p.created DESC, p.id DESC",
            &[since],
            limit,
        )
        .await
    }

    async fn admin_list_app_deployments_created_since(
        &self,
        since: DateTime<Utc>,
        limit: u64,
    ) -> DbResult<(Vec<AppDeployment>, u64)> {
        self.fetch_recent(
            "d.*",
            "FROM app_deployment d \
             JOIN subscription_line_item sli ON sli.id = d.subscription_line_item_id \
             JOIN subscription s ON s.id = sli.subscription_id \
             WHERE s.is_setup = 1 AND d.created >= ?",
            "d.created DESC, d.id DESC",
            &[since],
            limit,
        )
        .await
    }

    async fn admin_list_payments_paid_since(
        &self,
        since: DateTime<Utc>,
        limit: u64,
    ) -> DbResult<(Vec<crate::PaidSubscriptionPayment>, u64)> {
        self.fetch_recent(
            "sp.*, s.name AS subscription_name, c.base_currency AS company_base_currency",
            "FROM subscription_payment sp \
             JOIN subscription s ON s.id = sp.subscription_id \
             JOIN company c ON c.id = s.company_id \
             WHERE sp.is_paid = 1 AND sp.paid_at >= ?",
            "sp.paid_at DESC, sp.created DESC",
            &[since],
            limit,
        )
        .await
    }

    async fn admin_list_refunds_paid_since(
        &self,
        since: DateTime<Utc>,
    ) -> DbResult<Vec<crate::SubscriptionPayment>> {
        Ok(sqlx::query_as(
            "SELECT * FROM subscription_payment \
             WHERE is_paid = 1 AND payment_type = 3 AND paid_at >= ? \
             ORDER BY paid_at DESC, created DESC",
        )
        .bind(since)
        .fetch_all(&self.db)
        .await?)
    }

    async fn admin_sum_payments_paid_since(
        &self,
        since: DateTime<Utc>,
    ) -> DbResult<Vec<crate::PaymentTotal>> {
        Ok(sqlx::query_as(
            "SELECT currency, payment_type, \
             CAST(COUNT(*) AS UNSIGNED) AS count, \
             CAST(SUM(amount) AS UNSIGNED) AS amount, \
             CAST(SUM(tax) AS UNSIGNED) AS tax \
             FROM subscription_payment \
             WHERE is_paid = 1 AND paid_at >= ? \
             GROUP BY currency, payment_type \
             ORDER BY currency, payment_type",
        )
        .bind(since)
        .fetch_all(&self.db)
        .await?)
    }
}

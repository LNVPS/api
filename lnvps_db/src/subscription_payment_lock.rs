use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use anyhow::anyhow;
use sqlx::mysql::MySqlPoolOptions;
use sqlx::pool::PoolConnection;
use sqlx::{MySql, MySqlPool};
use tokio::runtime::Handle;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use tokio::time::timeout;

use crate::{DbError, DbResult};

const MAX_CONNECTIONS: u32 = 4;
const POOL_TIMEOUT: Duration = Duration::from_secs(1);
const GATE_TIMEOUT: Duration = Duration::from_secs(5);
const MYSQL_LOCK_TIMEOUT_SECS: u32 = 5;
const MYSQL_QUERY_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Clone)]
pub(crate) struct PaymentLocks {
    pool: MySqlPool,
    gates: Arc<Mutex<HashMap<u64, Weak<SubscriptionGate>>>>,
}

impl PaymentLocks {
    pub(crate) fn new(db: &MySqlPool) -> Self {
        // Keep payment queries and named lock holders in separate pools.
        let pool = MySqlPoolOptions::new()
            .max_connections(MAX_CONNECTIONS)
            .acquire_timeout(POOL_TIMEOUT)
            .connect_lazy_with((*db.connect_options()).clone());
        Self {
            pool,
            gates: Default::default(),
        }
    }

    pub(crate) async fn lock(&self, subscription_id: u64) -> DbResult<MySqlPaymentLock> {
        let gate = {
            let mut gates = self.gates.lock().unwrap();
            let entry = gates.entry(subscription_id).or_default();
            entry.upgrade().unwrap_or_else(|| {
                let gate = Arc::new(SubscriptionGate {
                    subscription_id,
                    gates: Arc::downgrade(&self.gates),
                    mutex: Arc::new(AsyncMutex::new(())),
                });
                *entry = Arc::downgrade(&gate);
                gate
            })
        };
        let local = timeout(GATE_TIMEOUT, gate.mutex.clone().lock_owned())
            .await
            .map_err(|_| DbError::SubscriptionPaymentBusy)?;
        let conn = self.pool.acquire().await.map_err(|err| match err {
            sqlx::Error::PoolTimedOut => DbError::SubscriptionPaymentBusy,
            err => err.into(),
        })?;
        let mut lock = MySqlPaymentLock {
            conn: Some(conn),
            runtime: Handle::current(),
            _local: local,
            gate,
        };
        let got: Option<i64> = timeout(
            MYSQL_QUERY_TIMEOUT,
            sqlx::query_scalar(
                "SELECT GET_LOCK(SHA1(CONCAT(DATABASE(), ':subscription-payment:', ?)), ?)",
            )
            .bind(subscription_id)
            .bind(MYSQL_LOCK_TIMEOUT_SECS)
            .fetch_one(&mut **lock.conn.as_mut().unwrap()),
        )
        .await
        .map_err(|_| DbError::SubscriptionPaymentBusy)??;
        match got {
            Some(1) => Ok(lock),
            Some(0) => {
                drop(lock.conn.take());
                Err(DbError::SubscriptionPaymentBusy)
            }
            _ => Err(DbError::Other(anyhow!(
                "GET_LOCK failed for subscription payment"
            ))),
        }
    }
}

struct SubscriptionGate {
    subscription_id: u64,
    gates: Weak<Mutex<HashMap<u64, Weak<SubscriptionGate>>>>,
    mutex: Arc<AsyncMutex<()>>,
}

impl Drop for SubscriptionGate {
    fn drop(&mut self) {
        if let Some(gates) = self.gates.upgrade() {
            let mut gates = gates.lock().unwrap();
            if gates
                .get(&self.subscription_id)
                .is_some_and(|gate| gate.strong_count() == 0)
            {
                gates.remove(&self.subscription_id);
            }
        }
    }
}

pub(crate) struct MySqlPaymentLock {
    conn: Option<PoolConnection<MySql>>,
    runtime: Handle,
    _local: OwnedMutexGuard<()>,
    gate: Arc<SubscriptionGate>,
}

impl MySqlPaymentLock {
    pub(crate) async fn release(mut self) {
        let released = timeout(
            POOL_TIMEOUT,
            sqlx::query_scalar::<_, Option<i64>>(
                "SELECT RELEASE_LOCK(SHA1(CONCAT(DATABASE(), ':subscription-payment:', ?)))",
            )
            .bind(self.gate.subscription_id)
            .fetch_one(&mut **self.conn.as_mut().unwrap()),
        )
        .await;
        match released {
            Ok(Ok(Some(1))) => drop(self.conn.take()),
            result => log::warn!("Failed to release subscription payment lock: {result:?}"),
        }
    }
}

impl Drop for MySqlPaymentLock {
    fn drop(&mut self) {
        if let Some(mut conn) = self.conn.take() {
            let _runtime = self.runtime.enter();
            conn.close_on_drop();
            drop(conn);
        }
    }
}

#[cfg(test)]
mod tests;

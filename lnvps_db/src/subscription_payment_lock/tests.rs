use std::future::{Future, poll_fn};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;

use anyhow::{Context, Result};
use uuid::Uuid;

use super::*;

fn next_subscription_id() -> u64 {
    // Start at a random offset for each run and reserve a disjoint range for each test.
    static NEXT_ID: LazyLock<AtomicU64> =
        LazyLock::new(|| AtomicU64::new(Uuid::new_v4().as_u64_pair().1 >> 1));
    NEXT_ID.fetch_add(u64::from(MAX_CONNECTIONS) + 1, Ordering::Relaxed)
}

async fn setup() -> Result<Option<(MySqlPool, PaymentLocks)>> {
    let Ok(url) = std::env::var("LNVPS_TEST_DATABASE_URL") else {
        eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping");
        return Ok(None);
    };
    let pool = MySqlPool::connect(&url).await?;
    let locks = PaymentLocks::new(&pool);
    Ok(Some((pool, locks)))
}

#[tokio::test]
async fn same_subscription_waits_without_taking_a_connection() -> Result<()> {
    let Some((_, locks)) = setup().await? else {
        return Ok(());
    };
    let id = next_subscription_id();
    let first = locks.lock(id).await?;
    let other_handle = locks.clone();
    let mut second = Box::pin(other_handle.lock(id));
    poll_fn(|cx| {
        assert!(second.as_mut().poll(cx).is_pending());
        assert_eq!(locks.pool.size(), 1);
        Poll::Ready(())
    })
    .await;
    let unrelated = locks.lock(id + 1).await?;
    assert_eq!(locks.pool.size(), 2);
    assert!(matches!(
        timeout(GATE_TIMEOUT + POOL_TIMEOUT, second).await?,
        Err(DbError::SubscriptionPaymentBusy)
    ));
    assert_eq!(locks.pool.size(), 2);
    first.release().await;
    let second = timeout(POOL_TIMEOUT * 2, other_handle.lock(id)).await??;
    second.release().await;
    unrelated.release().await;
    assert!(locks.gates.lock().unwrap().is_empty());
    Ok(())
}

#[tokio::test]
async fn saturated_lock_pool_times_out_and_discarded_guard_releases_its_lock() -> Result<()> {
    let Some((pool, locks)) = setup().await? else {
        return Ok(());
    };
    let first_id = next_subscription_id();
    let extra_id = first_id + u64::from(MAX_CONNECTIONS);
    let mut held = Vec::new();
    for id in first_id..extra_id {
        held.push(locks.lock(id).await?);
    }
    assert!(matches!(
        timeout(POOL_TIMEOUT * 3, locks.lock(extra_id)).await?,
        Err(DbError::SubscriptionPaymentBusy)
    ));
    assert_eq!(locks.pool.size(), MAX_CONNECTIONS);
    assert_eq!(locks.gates.lock().unwrap().len(), MAX_CONNECTIONS as usize);

    drop(held.pop().unwrap());
    let replacement = locks.lock(extra_id).await?;
    let observer = PaymentLocks::new(&pool);
    let previous = timeout(POOL_TIMEOUT * 2, observer.lock(extra_id - 1))
        .await
        .context("the discarded connection did not release its lock")??;
    previous.release().await;
    replacement.release().await;
    for lock in held {
        lock.release().await;
    }
    assert!(locks.gates.lock().unwrap().is_empty());
    Ok(())
}

#[tokio::test]
async fn named_lock_contention_times_out_and_failed_release_discards_the_connection() -> Result<()>
{
    let Some((pool, locks)) = setup().await? else {
        return Ok(());
    };
    let id = next_subscription_id();
    let blocker = PaymentLocks::new(&pool).lock(id).await?;
    assert!(matches!(
        timeout(MYSQL_QUERY_TIMEOUT + POOL_TIMEOUT, locks.lock(id)).await?,
        Err(DbError::SubscriptionPaymentBusy)
    ));
    blocker.release().await;

    let mut lock = locks.lock(id).await?;
    let conn = &mut **lock.conn.as_mut().context("missing lock connection")?;
    let connection_id: u64 = sqlx::query_scalar("SELECT CONNECTION_ID()")
        .fetch_one(&mut *conn)
        .await?;
    let released: u64 = sqlx::query_scalar("SELECT RELEASE_ALL_LOCKS()")
        .fetch_one(conn)
        .await?;
    assert_eq!(released, 1);
    lock.release().await;
    let mut next = locks.lock(id).await?;
    let replacement_id: u64 = sqlx::query_scalar("SELECT CONNECTION_ID()")
        .fetch_one(&mut **next.conn.as_mut().context("missing lock connection")?)
        .await?;
    assert_ne!(connection_id, replacement_id);
    next.release().await;
    Ok(())
}

#[test]
fn dropping_lock_outside_its_runtime_releases_it() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let Some((pool, locks)) = runtime.block_on(setup())? else {
        return Ok(());
    };
    let id = next_subscription_id();
    let lock = runtime.block_on(locks.lock(id))?;
    drop(lock);
    runtime.block_on(async {
        let observer = PaymentLocks::new(&pool);
        let lock = timeout(POOL_TIMEOUT * 2, observer.lock(id)).await??;
        lock.release().await;
        Ok(())
    })
}

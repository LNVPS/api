use super::*;

/// Needs no database: nothing listens on this port.
#[tokio::test]
async fn a_failed_lock_leaves_no_gate_behind() {
    let db = MySqlPoolOptions::new()
        .connect_lazy("mysql://root@127.0.0.1:1/lnvps")
        .unwrap();
    let locks = PaymentLocks::new(&db);
    assert!(matches!(
        locks.lock(1).await,
        Err(DbError::SubscriptionPaymentBusy)
    ));
    assert!(locks.gates.lock().unwrap().is_empty());
}

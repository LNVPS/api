//! E2E tests for `vm.user_data_cleared`, which records that a first-boot script
//! was erased, so a later reinstall knows to remove its snippet from the host.

#[cfg(test)]
mod tests {
    use crate::client::*;
    use crate::db;
    use lnvps_db::LNVpsDbBase;
    use nostr::Keys;
    use reqwest::StatusCode;
    use serde_json::json;
    use sqlx::MySqlPool;

    const SCRIPT: Option<&str> = Some("#!/bin/sh\necho script");

    async fn user(pool: &MySqlPool) -> u64 {
        db::ensure_user(pool, &Keys::generate()).await.unwrap()
    }

    async fn seed_vm(pool: &MySqlPool, user_id: u64, script: Option<&str>) -> db::SeededVm {
        // The label names the OS image, which must be unique.
        let [a, b, c, d, ..] = db::rand_bytes32();
        let label = format!("e2e-user-data-{:08x}", u32::from_be_bytes([a, b, c, d]));
        let vm = db::seed_standalone_vm(pool, user_id, &label, "")
            .await
            .unwrap();
        sqlx::query("UPDATE vm SET user_data = ? WHERE id = ?")
            .bind(script)
            .bind(vm.vm_id)
            .execute(pool)
            .await
            .unwrap();
        vm
    }

    async fn stored(pool: &MySqlPool, vm_id: u64) -> (Option<String>, bool) {
        sqlx::query_as("SELECT user_data, user_data_cleared FROM vm WHERE id = ?")
            .bind(vm_id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn transfer_records_that_a_script_was_erased() {
        bootstrap_admin().await.unwrap();
        let admin = admin_client();
        let pool = db::connect().await.unwrap();

        for script in [SCRIPT, None] {
            let vm = seed_vm(&pool, user(&pool).await, script).await;
            // The second transfer finds no script and must keep the record.
            for _ in 0..2 {
                let resp = admin
                    .post_auth(
                        &format!("/api/admin/v1/vms/{}/transfer", vm.vm_id),
                        &json!({"user_id": user(&pool).await}),
                    )
                    .await
                    .unwrap();
                assert_status(resp, StatusCode::OK).await.unwrap();
                assert_eq!(stored(&pool, vm.vm_id).await, (None, script.is_some()));
            }
            db::hard_delete_seeded_vm(&pool, &vm).await.unwrap();
        }
        pool.close().await;
    }

    /// Move a VM's line item to another subscription.
    async fn bill_to(pool: &MySqlPool, vm_id: u64, subscription_id: u64) {
        sqlx::query(
            "UPDATE subscription_line_item SET subscription_id = ? \
             WHERE id = (SELECT subscription_line_item_id FROM vm WHERE id = ?)",
        )
        .bind(subscription_id)
        .bind(vm_id)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn late_payment_records_that_a_script_was_erased() {
        let pool = db::connect().await.unwrap();
        let lnvps = db::lnvps_db().await.unwrap();
        let user_id = user(&pool).await;
        let deleted = seed_vm(&pool, user_id, SCRIPT).await;
        let deleted_without_script = seed_vm(&pool, user_id, None).await;
        let kept = seed_vm(&pool, user_id, SCRIPT).await;
        let vms = [&deleted, &deleted_without_script, &kept];

        // One payment covers all three.
        let subscription_id = deleted.subscription_id;
        for vm in vms {
            bill_to(&pool, vm.vm_id, subscription_id).await;
        }
        let payment_id = db::rand_bytes32().to_vec();
        sqlx::query(
            "INSERT INTO subscription_payment (id, subscription_id, user_id, created, expires, \
             amount, currency, payment_method, payment_type, external_data, is_paid, rate, \
             time_value, tax, processing_fee) \
             VALUES (?, ?, ?, NOW(), NOW(), 1000, 'BTC', 0, 0, 'invoice', 0, 1.0, 2592000, 0, 0)",
        )
        .bind(&payment_id)
        .bind(subscription_id)
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
        for vm in [&deleted, &deleted_without_script] {
            lnvps.delete_vm(vm.vm_id).await.unwrap();
            assert!(!stored(&pool, vm.vm_id).await.1);
        }

        let payment = lnvps.get_subscription_payment(&payment_id).await.unwrap();
        lnvps.subscription_payment_paid(&payment).await.unwrap();

        for vm in vms {
            assert!(!lnvps.get_vm(vm.vm_id).await.unwrap().deleted);
        }
        assert_eq!(stored(&pool, deleted.vm_id).await, (None, true));
        assert_eq!(
            stored(&pool, deleted_without_script.vm_id).await,
            (None, false)
        );
        // Never deleted, so the payment leaves its script alone.
        assert_eq!(
            stored(&pool, kept.vm_id).await,
            (SCRIPT.map(String::from), false)
        );
        for vm in vms {
            bill_to(&pool, vm.vm_id, vm.subscription_id).await;
        }
        for vm in vms {
            db::hard_delete_seeded_vm(&pool, vm).await.unwrap();
        }
        pool.close().await;
    }
}

#![cfg(feature = "admin")]

use lnvps_db::{AdminDb, CpuArch, LNVpsDbBase, LNVpsDbMysql, OsDistribution, VmOsImage};
use sqlx::Executor;
use sqlx::mysql::MySqlPoolOptions;

async fn db() -> Option<LNVpsDbMysql> {
    let url = std::env::var("LNVPS_TEST_DATABASE_URL").ok()?;
    let pool = MySqlPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    pool.execute("DROP DATABASE IF EXISTS vm_os_image_checksum_test")
        .await
        .unwrap();
    pool.execute("CREATE DATABASE vm_os_image_checksum_test")
        .await
        .unwrap();
    let base = url.rsplit_once('/').map(|(b, _)| b).unwrap_or(&url);
    let db = LNVpsDbMysql::new(&format!("{base}/vm_os_image_checksum_test"))
        .await
        .unwrap();
    db.migrate().await.unwrap();
    Some(db)
}

fn image(id: u64, tag: &str) -> VmOsImage {
    VmOsImage {
        id,
        distribution: OsDistribution::Debian,
        flavour: format!("server-{tag}"),
        version: format!("12-{tag}"),
        enabled: true,
        release_date: "2024-01-02T03:04:05Z".parse().unwrap(),
        url: format!("https://example.com/{tag}.qcow2"),
        cpu_arch: CpuArch::ARM64,
        default_username: Some(format!("user-{tag}")),
        sha2: Some(tag.repeat(64)),
        sha2_url: Some(format!("https://example.com/{tag}/SHA256SUMS")),
        encrypted: true,
    }
}

#[tokio::test]
async fn admin_os_image_writes_keep_every_field() {
    let Some(db) = db().await else {
        eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping");
        return;
    };

    let mut created = image(0, "a");
    created.id = db.admin_create_vm_os_image(&created).await.unwrap();
    let stored = db.admin_get_vm_os_image(created.id).await.unwrap();
    assert_eq!(format!("{stored:?}"), format!("{created:?}"));

    let updated = image(created.id, "b");
    db.admin_update_vm_os_image(&updated).await.unwrap();
    let stored = db.admin_get_vm_os_image(created.id).await.unwrap();
    assert_eq!(format!("{stored:?}"), format!("{updated:?}"));

    let updated = image(created.id, "c");
    db.update_os_image(&updated).await.unwrap();
    let stored = db.get_os_image(created.id).await.unwrap();
    assert_eq!(format!("{stored:?}"), format!("{updated:?}"));
}

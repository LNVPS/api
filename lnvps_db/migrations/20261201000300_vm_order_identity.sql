CREATE TABLE vm_order_identity (
    user_id BIGINT UNSIGNED NOT NULL,
    order_id BINARY(16) NOT NULL,
    request_digest BINARY(32) NOT NULL,
    vm_id BIGINT UNSIGNED NULL,
    subscription_id BIGINT UNSIGNED NULL,
    PRIMARY KEY (user_id, order_id),
    CHECK ((vm_id IS NULL) = (subscription_id IS NULL))
) ENGINE=InnoDB;

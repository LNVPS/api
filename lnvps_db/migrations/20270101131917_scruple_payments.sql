CREATE TABLE scruple_wallet
(
    company_id  INTEGER UNSIGNED NOT NULL,
    seed        TEXT             NOT NULL,
    next_index  INTEGER UNSIGNED NOT NULL DEFAULT 0,
    floor_index INTEGER UNSIGNED NOT NULL DEFAULT 0,
    paid_index  INTEGER UNSIGNED NOT NULL DEFAULT 0,
    created     DATETIME         NOT NULL DEFAULT NOW(),
    PRIMARY KEY (company_id),
    CONSTRAINT fk_scruple_wallet_company FOREIGN KEY (company_id) REFERENCES company (id)
);

CREATE TABLE scruple_address
(
    id               INTEGER UNSIGNED NOT NULL AUTO_INCREMENT,
    company_id       INTEGER UNSIGNED NOT NULL,
    derivation_index INTEGER UNSIGNED NOT NULL,
    address          VARCHAR(128)     NOT NULL,
    created          DATETIME         NOT NULL DEFAULT NOW(),
    reference        BINARY(32)       NOT NULL,
    user_id          INTEGER UNSIGNED NULL DEFAULT NULL,
    price_msat       BIGINT UNSIGNED  NULL DEFAULT NULL,
    quoted_grains    BIGINT UNSIGNED  NULL DEFAULT NULL,
    quote_expires    DATETIME         NULL DEFAULT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_scruple_address_address (address),
    UNIQUE KEY uk_scruple_address_reference (reference),
    UNIQUE KEY uk_scruple_address_index (company_id, derivation_index),
    CONSTRAINT fk_scruple_address_company FOREIGN KEY (company_id) REFERENCES company (id)
);

CREATE TABLE scruple_deposit
(
    id                 INTEGER UNSIGNED  NOT NULL AUTO_INCREMENT,
    scruple_address_id INTEGER UNSIGNED  NOT NULL,
    txid               VARCHAR(64)       NOT NULL,
    vout               INTEGER UNSIGNED  NOT NULL,
    grains             BIGINT UNSIGNED   NOT NULL,
    value_msat         BIGINT UNSIGNED   NOT NULL,
    status             SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    created            DATETIME          NOT NULL DEFAULT NOW(),
    settled            DATETIME          NULL DEFAULT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_scruple_deposit_outpoint (txid, vout),
    KEY ix_scruple_deposit_address (scruple_address_id),
    CONSTRAINT fk_scruple_deposit_address FOREIGN KEY (scruple_address_id) REFERENCES scruple_address (id)
);

ALTER TABLE onchain_address_owner
    ADD COLUMN payment_method SMALLINT UNSIGNED NOT NULL DEFAULT 4;

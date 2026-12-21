-- Password Vault schema change 2: per-view MFA, security questions, encrypted item details.
-- The vault backend has no Flyway (ddl-auto: none); run this by hand, once, on password_vault.
-- Every change is additive, so the version deployed before it keeps working.
-- MariaDB 10.11.

-- 1. The vault's own authenticator (TOTP), separate from the sign-in MFA in eternivity-auth.
--    secret_encrypted is AES-GCM under vault_mfa_encryption_key (HashiCorp Vault); never plain.
CREATE TABLE IF NOT EXISTS vault_mfa (
    user_id          VARCHAR(100) NOT NULL,
    secret_encrypted VARCHAR(512) NOT NULL,
    enabled_at       DATETIME     NULL,
    failed_attempts  INT          NOT NULL DEFAULT 0,
    locked_until     DATETIME     NULL,
    created_at       DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id),
    CONSTRAINT fk_vault_mfa_user FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci;

-- One-time recovery codes, stored as keyed hashes (HMAC-SHA-256), never as the codes themselves.
CREATE TABLE IF NOT EXISTS vault_mfa_recovery_codes (
    id         BIGINT       NOT NULL AUTO_INCREMENT,
    user_id    VARCHAR(100) NOT NULL,
    code_hash  CHAR(64)     NOT NULL,
    used_at    DATETIME     NULL,
    created_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_recovery_user (user_id),
    CONSTRAINT fk_recovery_user FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci;

-- 2. Key check: a known value encrypted in the browser with the vault key, so unlocking can tell
--    a wrong master password without fetching a saved password (which now needs an MFA code).
ALTER TABLE user_crypto_settings
    ADD COLUMN IF NOT EXISTS key_check_encrypted VARBINARY(255) NULL,
    ADD COLUMN IF NOT EXISTS key_check_iv        VARBINARY(32)  NULL;

-- 3. Encrypted item details. title, website and username move into meta_encrypted (encrypted in
--    the browser, bound to item_uid). The browser migrates old rows on unlock and the plain
--    columns are then cleared, so title must allow NULL.
ALTER TABLE vault_items
    ADD COLUMN IF NOT EXISTS item_uid                  CHAR(36)    NULL,
    ADD COLUMN IF NOT EXISTS meta_encrypted            BLOB        NULL,
    ADD COLUMN IF NOT EXISTS meta_iv                   VARBINARY(32) NULL,
    ADD COLUMN IF NOT EXISTS meta_algo                 VARCHAR(50) NULL,
    ADD COLUMN IF NOT EXISTS current_questions_version INT         NULL,
    MODIFY COLUMN title VARCHAR(255) NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uk_vault_item_uid ON vault_items (item_uid);

-- 4. Security questions: the whole set of questions and answers is one encrypted payload,
--    versioned as a whole (the questions may differ from one version to the next).
CREATE TABLE IF NOT EXISTS vault_security_question_sets (
    set_id            BIGINT       NOT NULL AUTO_INCREMENT,
    vault_item_id     BIGINT       NOT NULL,
    version_number    INT          NOT NULL,
    payload_encrypted BLOB         NOT NULL,
    payload_iv        VARBINARY(32) NOT NULL,
    encryption_algo   VARCHAR(50)  NOT NULL,
    created_at        DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by        VARCHAR(100) NOT NULL,
    PRIMARY KEY (set_id),
    UNIQUE KEY uk_question_set_version (vault_item_id, version_number),
    CONSTRAINT fk_question_set_item FOREIGN KEY (vault_item_id) REFERENCES vault_items (vault_item_id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci;

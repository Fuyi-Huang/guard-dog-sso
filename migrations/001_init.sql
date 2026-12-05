-- Guard-Dog SSO MySQL 8.0 初始化表结构

CREATE TABLE IF NOT EXISTS users (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    username        VARCHAR(64) NULL UNIQUE,
    email           VARCHAR(255) NULL UNIQUE,
    email_verified  TINYINT(1) NOT NULL DEFAULT 0,
    phone           VARCHAR(32) NULL UNIQUE,
    phone_verified  TINYINT(1) NOT NULL DEFAULT 0,
    nickname        VARCHAR(64) NOT NULL DEFAULT '',
    avatar_url      VARCHAR(512) NOT NULL DEFAULT '',
    roles           JSON NOT NULL,
    status          VARCHAR(16) NOT NULL DEFAULT 'active',
    session_version INT UNSIGNED NOT NULL DEFAULT 1,
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS user_passwords (
    user_id       BIGINT UNSIGNED NOT NULL PRIMARY KEY,
    password_hash VARCHAR(255) NOT NULL,
    updated_at    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    CONSTRAINT fk_user_passwords_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    user_id          BIGINT UNSIGNED NOT NULL,
    credential_id    VARBINARY(1024) NOT NULL,
    public_key       BLOB NOT NULL,
    attestation_type VARCHAR(32) NOT NULL DEFAULT 'none',
    aaguid           CHAR(36) NULL,
    sign_count       BIGINT UNSIGNED NOT NULL DEFAULT 0,
    transports       JSON NOT NULL,
    backup_eligible  TINYINT(1) NOT NULL DEFAULT 0,
    backup_state     TINYINT(1) NOT NULL DEFAULT 0,
    device_name      VARCHAR(100) NOT NULL DEFAULT 'Passkey',
    created_at       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    last_used_at     DATETIME(3) NULL,
    UNIQUE KEY uk_webauthn_credential_id (credential_id),
    KEY idx_webauthn_user_id (user_id),
    CONSTRAINT fk_webauthn_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS login_audit_logs (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    user_id     BIGINT UNSIGNED NULL,
    event_type  VARCHAR(32) NOT NULL,
    auth_method VARCHAR(32) NOT NULL,
    ip          VARCHAR(45) NULL,
    user_agent  VARCHAR(512) NULL,
    detail      JSON NOT NULL,
    created_at  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    KEY idx_audit_user_time (user_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

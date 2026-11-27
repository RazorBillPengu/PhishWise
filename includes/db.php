<?php
// ---------- Settings ----------
// Defaults below are for XAMPP on your own computer.
// On a real host (e.g. Hostinger) create includes/config.local.php with the host's
// details instead (see config.local.php.example). It overrides these defaults.
$localConfig = __DIR__ . '/config.local.php';
if (is_file($localConfig)) {
    require $localConfig;
}
defined('DB_HOST')   || define('DB_HOST', '127.0.0.1');
defined('DB_USER')   || define('DB_USER', 'root');
defined('DB_PASS')   || define('DB_PASS', '');     // XAMPP's root has no password by default
defined('DB_NAME')   || define('DB_NAME', 'phishwise');
defined('APP_DEBUG') || define('APP_DEBUG', true); // real errors are shown on YOUR computer only

defined('APP_URL')    || define('APP_URL', '');    // public address of the site, e.g. https://example.com/phishwise (needed for emailed links on a live host)
defined('APP_SECRET') || define('APP_SECRET', ''); // any long random text; encrypts two-step secrets stored in the database

defined('MAIL_TRANSPORT') || define('MAIL_TRANSPORT', 'log');            // 'log' (testing), 'mail' (PHP mail()) or 'smtp'
defined('MAIL_FROM')      || define('MAIL_FROM', 'no-reply@example.com');
defined('MAIL_FROM_NAME') || define('MAIL_FROM_NAME', 'PhishWise');
defined('SMTP_HOST')      || define('SMTP_HOST', '');
defined('SMTP_PORT')      || define('SMTP_PORT', 465);
defined('SMTP_SECURE')    || define('SMTP_SECURE', 'ssl');               // 'ssl' (port 465), 'tls' (port 587) or ''
defined('SMTP_USER')      || define('SMTP_USER', '');
defined('SMTP_PASS')      || define('SMTP_PASS', '');

defined('CERT_PASS_PERCENT') || define('CERT_PASS_PERCENT', 80);         // best quiz AND simulation score needed for a certificate

// ---------- Tables: created on first run, upgraded automatically ----------
const SCHEMA_VERSION = 3;

function add_column(mysqli $c, string $table, string $column, string $definition): void
{
    if ($c->query("SHOW COLUMNS FROM `$table` LIKE '$column'")->num_rows === 0) {
        $c->query("ALTER TABLE `$table` ADD COLUMN `$column` $definition");
    }
}

function ensure_schema(mysqli $c): void
{
    $c->query('CREATE TABLE IF NOT EXISTS app_meta (k VARCHAR(50) PRIMARY KEY, v VARCHAR(50) NOT NULL) ENGINE=InnoDB');
    $row = $c->query("SELECT v FROM app_meta WHERE k = 'schema_version'")->fetch_row();
    if ($row && (int)$row[0] >= SCHEMA_VERSION) return;   // already up to date (the normal case)

    $c->query(<<<'SQL'
CREATE TABLE IF NOT EXISTS users (
    id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    username      VARCHAR(30)  NOT NULL UNIQUE,
    email         VARCHAR(190) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role          ENUM('user','admin') NOT NULL DEFAULT 'user',
    created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at DATETIME NULL,
    mfa_enabled   TINYINT(1) NOT NULL DEFAULT 0,
    mfa_secret    VARCHAR(255) NULL,
    mfa_last_step BIGINT UNSIGNED NULL
) ENGINE=InnoDB
SQL);
    // Upgrades for databases created by older versions of the app
    add_column($c, 'users', 'role', "ENUM('user','admin') NOT NULL DEFAULT 'user' AFTER password_hash");
    add_column($c, 'users', 'last_login_at', 'DATETIME NULL');
    add_column($c, 'users', 'mfa_enabled', 'TINYINT(1) NOT NULL DEFAULT 0');
    add_column($c, 'users', 'mfa_secret', 'VARCHAR(255) NULL');
    add_column($c, 'users', 'mfa_last_step', 'BIGINT UNSIGNED NULL');

    $c->query(<<<'SQL'
CREATE TABLE IF NOT EXISTS test_results (
    id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id    INT UNSIGNED NOT NULL,
    test_type  ENUM('quiz','simulation') NOT NULL,
    score      SMALLINT UNSIGNED NOT NULL,
    total      SMALLINT UNSIGNED NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_user_type_date (user_id, test_type, created_at),
    CONSTRAINT fk_result_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB
SQL);

    $c->query(<<<'SQL'
CREATE TABLE IF NOT EXISTS password_resets (
    id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id    INT UNSIGNED NOT NULL,
    token_hash CHAR(64) NOT NULL,
    expires_at DATETIME NOT NULL,
    used_at    DATETIME NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_token (token_hash),
    INDEX idx_user_created (user_id, created_at),
    CONSTRAINT fk_reset_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB
SQL);

    $c->query(<<<'SQL'
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
    id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id    INT UNSIGNED NOT NULL,
    code_hash  CHAR(64) NOT NULL,
    used_at    DATETIME NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_user_code (user_id, code_hash),
    CONSTRAINT fk_recovery_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB
SQL);

    $c->query(<<<'SQL'
CREATE TABLE IF NOT EXISTS certificates (
    id        INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id   INT UNSIGNED NOT NULL UNIQUE,
    code      VARCHAR(20) NOT NULL UNIQUE,
    full_name VARCHAR(80) NOT NULL,
    quiz_pct  TINYINT UNSIGNED NOT NULL,
    sim_pct   TINYINT UNSIGNED NOT NULL,
    issued_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_cert_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB
SQL);

    $c->query("REPLACE INTO app_meta (k, v) VALUES ('schema_version', '" . SCHEMA_VERSION . "')");
}

// ---------- Connection ----------
function db(): mysqli
{
    static $conn = null;
    if ($conn !== null) return $conn;

    mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT); // errors become exceptions

    try {
        $c = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
    } catch (mysqli_sql_exception $e) {
        if ((int)$e->getCode() !== 1049) throw $e;   // 1049 = database doesn't exist yet
        // Local development only: create it. (Hosting providers: create the database in their control panel.)
        $tmp = new mysqli(DB_HOST, DB_USER, DB_PASS);
        $tmp->query('CREATE DATABASE IF NOT EXISTS `' . DB_NAME . '` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci');
        $tmp->close();
        $c = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
    }

    $c->set_charset('utf8mb4');
    ensure_schema($c);

    $conn = $c;
    return $conn;
}

// ---------- Prepared-statement helpers (this is what stops SQL injection) ----------
function db_all(string $sql, string $types = '', array $params = []): array
{
    $stmt = db()->prepare($sql);
    if ($types !== '') $stmt->bind_param($types, ...$params);
    $stmt->execute();
    $res  = $stmt->get_result();
    $rows = $res ? $res->fetch_all(MYSQLI_ASSOC) : [];
    $stmt->close();
    return $rows;
}

function db_run(string $sql, string $types = '', array $params = []): void
{
    db_exec($sql, $types, $params);
}

/** Like db_run, but returns the number of rows changed. */
function db_exec(string $sql, string $types = '', array $params = []): int
{
    $stmt = db()->prepare($sql);
    if ($types !== '') $stmt->bind_param($types, ...$params);
    $stmt->execute();
    $n = $stmt->affected_rows;
    $stmt->close();
    return (int)$n;
}

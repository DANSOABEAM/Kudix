<?php
/**
 * Brings an existing KUDIX database to the newest schema version (command line only).
 *
 *   php tools/upgrade_database.php --check                 shows what would change; changes nothing
 *   php tools/upgrade_database.php --admin-user=root       makes the changes
 *
 * Make a backup first. The everyday database user may not change tables, so this asks for a database
 * account that may. That account is used once and never saved. Running it twice does no harm.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$opt = getopt('', ['check', 'admin-user:', 'admin-password:']); $check = isset($opt['check']);
function stop(string $m): never { fwrite(STDERR, "\nSTOPPED: $m\n"); exit(1); }
$file = rtrim(getenv('KUDIX_PRIVATE') ?: dirname(__DIR__, 3) . '/kudix_private', '/\\') . '/kudix.json';
$config = is_file($file) ? json_decode((string) file_get_contents($file), true) : null; if (!is_array($config)) { stop('KUDIX is not set up yet. Run tools/setup.php first.'); }
$c = $config['db']; $user = $c['user']; $password = $c['password'];
if (!$check) {
    $user = $opt['admin-user'] ?? null; if ($user === null) { stop('Give a database account that may change tables, for example --admin-user=root. Use --check to look first.'); }
    if (isset($opt['admin-password']) || in_array('--admin-password=', $argv, true)) { $password = (string) ($opt['admin-password'] ?? ''); } else { echo "Password of $user (visible as you type, Enter for none): "; $password = rtrim((string) fgets(STDIN), "\r\n"); }
}
try { $db = new PDO("mysql:host={$c['host']};port=" . (int) ($c['port'] ?? 3306) . ";dbname={$c['name']};charset=utf8mb4", $user, $password, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]); $db->exec("SET time_zone = '+00:00'"); }
catch (PDOException $x) { stop('Could not connect: ' . $x->getMessage()); }
$one = static function (string $sql, array $p = []) use ($db): mixed { $s = $db->prepare($sql); $s->execute($p); return $s->fetchColumn(); };
$column = static fn(string $t, string $n): bool => (int) $one('SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?', [$t, $n]) > 0;
$index = static fn(string $t, string $n): bool => (int) $one('SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?', [$t, $n]) > 0;
$has = static fn(string $v): bool => (int) $one('SELECT COUNT(*) FROM schema_versions WHERE version = ?', [$v]) > 0;
if (!$has('1.0.0')) { stop('This does not look like a complete KUDIX database.'); }
echo "Database {$c['name']}, schema version " . $one('SELECT version FROM schema_versions ORDER BY id DESC LIMIT 1') . "\n";

// Each step: [what it does, whether it is still needed, SQL].
$steps = [
    ['Add the phone banking PIN', !$column('customer_portal_users', 'pin_hash'), 'ALTER TABLE customer_portal_users ADD COLUMN pin_hash VARCHAR(255) NULL DEFAULT NULL AFTER last_login_at'],
    ['Count wrong PINs', !$column('customer_portal_users', 'pin_failed'), 'ALTER TABLE customer_portal_users ADD COLUMN pin_failed INT UNSIGNED NOT NULL DEFAULT 0 AFTER pin_hash'],
    ['Index phone sessions by number', !$index('ussd_sessions', 'ix_ussd_sessions_msisdn_created_at'), 'ALTER TABLE ussd_sessions ADD KEY ix_ussd_sessions_msisdn_created_at (tenant_id, msisdn, created_at)'],
];
// Starting permissions of roles in institutions registered from now on. Roles that already exist are not touched.
$grants = ['tenant_admin' => ['fixed_deposits.view', 'fixed_deposits.edit'], 'operations_manager' => ['fixed_deposits.break', 'budgets.approve', 'payments.create', 'payments.export'], 'branch_manager' => ['fixed_deposits.break', 'payments.create', 'payments.approve'], 'customer_service' => ['fixed_deposits.create', 'payments.view', 'payments.create'], 'teller' => ['payments.view', 'payments.create'], 'cashier' => ['payments.view', 'payments.create'], 'accountant' => ['payments.create', 'payments.export']];
foreach ($grants as $role => $codes) { foreach ($codes as $code) {
    $r = $one('SELECT id FROM role_templates WHERE code = ?', [$role]); $p = $one("SELECT id FROM permissions WHERE code = ? AND scope = 'tenant'", [$code]); if ($r === false || $p === false) { continue; }
    $steps[] = ["New institutions: $role may use $code", (int) $one('SELECT COUNT(*) FROM role_template_permissions WHERE role_template_id = ? AND permission_id = ?', [$r, $p]) === 0, 'INSERT INTO role_template_permissions (role_template_id, permission_id) VALUES (' . (int) $r . ', ' . (int) $p . ')'];
} }
// The General Manager role: every page and action. It is added to each institution, but nobody holds it until an administrator gives it.
$steps[] = ['Add the General Manager role', $one("SELECT id FROM role_templates WHERE code = 'general_manager'") === false, "INSERT INTO role_templates (code, name, description, default_scope) VALUES ('general_manager', 'General Manager', 'Every page and action, for an owner or manager; a second person still approves their requests', 'tenant')"];
$steps[] = ['Give the General Manager role its permissions', (int) $one("SELECT COUNT(*) FROM role_template_permissions x JOIN role_templates r ON r.id = x.role_template_id WHERE r.code = 'general_manager'") < (int) $one("SELECT COUNT(*) FROM permissions WHERE scope = 'tenant'"), "INSERT IGNORE INTO role_template_permissions (role_template_id, permission_id) SELECT r.id, p.id FROM role_templates r JOIN permissions p ON p.scope = 'tenant' WHERE r.code = 'general_manager'"];
$missing = "FROM tenants t WHERE NOT EXISTS (SELECT 1 FROM roles r WHERE r.tenant_id = t.id AND (r.code = 'general_manager' OR r.name = 'General Manager'))";
$steps[] = ['Add the General Manager role to each institution', (int) $one("SELECT COUNT(*) $missing") > 0, "INSERT INTO roles (tenant_id, code, name, description, is_system) SELECT t.id, x.code, x.name, x.description, 1 FROM (SELECT t.id $missing) t JOIN role_templates x ON x.code = 'general_manager'"];
$steps[] = ['Give each institution\'s General Manager role its permissions', (int) $one("SELECT COUNT(*) $missing") > 0 || (int) $one("SELECT COUNT(*) FROM roles r WHERE r.code = 'general_manager' AND NOT EXISTS (SELECT 1 FROM role_permissions x WHERE x.tenant_id = r.tenant_id AND x.role_id = r.id)") > 0, "INSERT INTO role_permissions (tenant_id, role_id, permission_id) SELECT r.tenant_id, r.id, p.id FROM (SELECT r.id, r.tenant_id FROM roles r WHERE r.code = 'general_manager' AND NOT EXISTS (SELECT 1 FROM role_permissions x WHERE x.tenant_id = r.tenant_id AND x.role_id = r.id)) r JOIN permissions p ON p.scope = 'tenant'"];
$steps[] = ['Record schema version 1.1.0', !$has('1.1.0'), "INSERT INTO schema_versions (version, description) VALUES ('1.1.0', 'PIN for phone banking')"];

// Version 1.2.0: emails to institutions, staff birthdays, and more messages to customers.
$steps[] = ['Add the date of birth of staff', !$column('users', 'date_of_birth'), 'ALTER TABLE users ADD COLUMN date_of_birth DATE NULL DEFAULT NULL AFTER job_title'];
$steps[] = ['Add the emails to institutions', !$column('institution_emails', 'id'), <<<'SQL'
CREATE TABLE `institution_emails` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `event_code` VARCHAR(60) NOT NULL,
  `recipient` VARCHAR(190) NOT NULL,
  `subject` VARCHAR(190) NOT NULL,
  `body` TEXT NOT NULL,
  `status` ENUM('queued','sending','sent','saved','failed','cancelled') NOT NULL DEFAULT 'queued',
  `attempts` INT UNSIGNED NOT NULL DEFAULT 0,
  `due_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `next_attempt_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `server_answer` VARCHAR(500) NULL DEFAULT NULL,
  `sent_at` DATETIME NULL DEFAULT NULL,
  `dedupe_key` VARCHAR(120) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_institution_emails_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_institution_emails_dedupe_key` (`tenant_id`,`dedupe_key`),
  KEY `ix_institution_emails_status_next_attempt_at` (`status`,`next_attempt_at`),
  CONSTRAINT `fk_institution_emails_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Emails from the platform to an institution, with their result'
SQL];
// Institutions that already chose their SMS get the new ones switched on. Others get them when their SMS first works. Frozen and held accounts stay off, as on the settings page.
foreach ([
    'customer.kyc' => 'Dear {name}, we need to check your identity details again. Please visit us with a valid ID. {institution}',
    'customer.updated' => 'Dear {name}, we changed your {what} in our records on {date}. If this was not you, call us at once. {institution}',
    'customer.status' => 'Dear {name}, your customer record with us is now {status}. Please contact us if you have a question. {institution}',
    'customer.birthday' => 'Dear {name}, happy birthday! We wish you good health and joy in the year ahead. {institution}',
    'savings.interest' => 'Dear {name}, interest of {amount} was added to your account {account} on {date}. Balance {balance}. {institution}',
    'savings.dormant' => 'Dear {name}, your account {account} is now dormant because it was not used for a long time. Please visit us to use it again. {institution}',
    'savings.active' => 'Dear {name}, your account {account} can be used again. {institution}',
    'savings.closed' => 'Dear {name}, your account {account} was closed on {date}. If you did not ask for this, call us at once. {institution}',
    'loan.fee' => 'Dear {name}, we received a fee of {amount} for loan {loan} on {date}. Receipt {receipt}. {institution}',
    'loan.charged' => 'Dear {name}, {amount} was added to your loan {loan} on {date}: {reason}. {institution}',
    'loan.changed' => 'Dear {name}, the repayment plan of your loan {loan} has changed. The next payment is due on {due} and the last one on {end}. {institution}',
    'deposit.changed' => 'Dear {name}, your fixed deposit {deposit} has a new instruction for its maturity: {what}. If you did not ask for this, call us at once. {institution}',
    'payment.failed' => 'Dear {name}, the payment of {amount}, reference {reference}, did not go through. Nothing changed on your account with us. {institution}',
    'portal.security' => 'Dear {name}, {what} on {date}. If this was not you, call us at once. {institution}',
    'staff.birthday' => 'Dear {name}, happy birthday! Thank you for your work. We wish you good health and joy in the year ahead. {institution}',
] as $event => $text) {
    $who = "FROM (SELECT DISTINCT m.tenant_id FROM message_templates m WHERE m.channel = 'sms' AND NOT EXISTS (SELECT 1 FROM message_templates x WHERE x.tenant_id = m.tenant_id AND x.channel = 'sms' AND x.event_code = '$event')) t";
    $steps[] = ["Switch on the SMS $event where SMS is already set up", (int) $one("SELECT COUNT(*) $who") > 0, "INSERT INTO message_templates (tenant_id, event_code, channel, locale, body, is_active) SELECT t.tenant_id, '$event', 'sms', 'en', " . $db->quote($text) . ", 1 $who"];
}
$steps[] = ['Record schema version 1.2.0', !$has('1.2.0'), "INSERT INTO schema_versions (version, description) VALUES ('1.2.0', 'Emails to institutions and staff birthdays')"];

$n = 0;
foreach ($steps as [$what, $needed, $sql]) {
    if (!$needed) { continue; } $n++; echo ($check ? 'Would do: ' : 'Doing: ') . "$what\n";
    if (!$check) { try { $db->exec($sql); } catch (PDOException $x) { stop("$what failed: " . $x->getMessage() . "\nEarlier steps are kept. Correct the cause and run this again."); } }
}
echo $n === 0 ? "Nothing to change. The database is up to date.\n" : ($check ? "\n$n change(s) needed. Make a backup, then run this again with --admin-user.\n" : "\nDone. $n change(s) made.\n");

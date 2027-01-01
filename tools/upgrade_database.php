<?php
/**
 * Brings an existing KUDIX database to the newest schema version (command line only).
 *
 *   php tools/upgrade_database.php --check --admin-user=root   shows what would change; changes nothing
 *   php tools/upgrade_database.php --admin-user=root           makes the changes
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
$plain = $check && !isset($opt['admin-user']);
if (!$plain) {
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
if (!$has('1.3.0')) { foreach ($grants as $role => $codes) { foreach ($codes as $code) {
    $r = $one('SELECT id FROM role_templates WHERE code = ?', [$role]); $p = $one("SELECT id FROM permissions WHERE code = ? AND scope = 'tenant'", [$code]); if ($r === false || $p === false) { continue; }
    $steps[] = ["New institutions: $role may use $code", (int) $one('SELECT COUNT(*) FROM role_template_permissions WHERE role_template_id = ? AND permission_id = ?', [$r, $p]) === 0, 'INSERT INTO role_template_permissions (role_template_id, permission_id) VALUES (' . (int) $r . ', ' . (int) $p . ')'];
} } }
// The General Manager role: every page and action. It is added to each institution, but nobody holds it until an administrator gives it.
$steps[] = ['Add the General Manager role', $one("SELECT id FROM role_templates WHERE code = 'general_manager'") === false, "INSERT INTO role_templates (code, name, description, default_scope) VALUES ('general_manager', 'General Manager', 'Every page and action, for an owner or manager; a second person still approves their requests', 'tenant')"];
$steps[] = ['Give the General Manager role its permissions', !$has('1.3.0') && (int) $one("SELECT COUNT(*) FROM role_template_permissions x JOIN role_templates r ON r.id = x.role_template_id WHERE r.code = 'general_manager'") < (int) $one("SELECT COUNT(*) FROM permissions WHERE scope = 'tenant'"), "INSERT IGNORE INTO role_template_permissions (role_template_id, permission_id) SELECT r.id, p.id FROM role_templates r JOIN permissions p ON p.scope = 'tenant' WHERE r.code = 'general_manager'"];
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
    $steps[] = ["Switch on the SMS $event where SMS is already set up", !$has('1.3.7') && (int) $one("SELECT COUNT(*) $who") > 0, "INSERT INTO message_templates (tenant_id, event_code, channel, locale, body, is_active) SELECT t.tenant_id, '$event', 'sms', 'en', " . $db->quote($text) . ", 1 $who"];
}
$steps[] = ['Record schema version 1.2.0', !$has('1.2.0'), "INSERT INTO schema_versions (version, description) VALUES ('1.2.0', 'Emails to institutions and staff birthdays')"];

// Version 1.3.0: guarantee fund (GF), areas with their officers, guarantors of customers, and checks of deposits.
$steps[] = ['Add the areas', !$column('areas', 'id'), <<<'SQL'
CREATE TABLE `areas` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `name` VARCHAR(100) NOT NULL,
  `cashier_user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_areas_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_areas_name` (`tenant_id`,`name`),
  CONSTRAINT `fk_areas_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_areas_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_areas_cashier_user_id` FOREIGN KEY (`tenant_id`,`cashier_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Areas where the institution works, each with its officer'
SQL];
$steps[] = ['Add the loan repayment account number and the area of customers', !$column('customers', 'loan_account_number'), "ALTER TABLE customers ADD COLUMN loan_account_number VARCHAR(40) NULL DEFAULT NULL AFTER customer_number, ADD COLUMN area_id BIGINT UNSIGNED NULL DEFAULT NULL AFTER photo_path, ADD UNIQUE KEY uq_customers_loan_account_number (tenant_id, loan_account_number), ADD CONSTRAINT fk_customers_area_id FOREIGN KEY (tenant_id, area_id) REFERENCES areas (tenant_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT"];
$steps[] = ['Add the guarantors of customers', !$column('customer_guarantors', 'id'), <<<'SQL'
CREATE TABLE `customer_guarantors` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `full_name` VARCHAR(150) NOT NULL,
  `phone` VARCHAR(20) NOT NULL,
  `alt_phone` VARCHAR(20) NULL DEFAULT NULL,
  `id_type` VARCHAR(40) NULL DEFAULT NULL,
  `id_number` VARCHAR(60) NULL DEFAULT NULL,
  `relationship` VARCHAR(60) NULL DEFAULT NULL,
  `occupation` VARCHAR(100) NULL DEFAULT NULL,
  `workplace` VARCHAR(150) NULL DEFAULT NULL,
  `address` VARCHAR(255) NULL DEFAULT NULL,
  `photo_path` VARCHAR(255) NULL DEFAULT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_customer_guarantors_tenant_row` (`tenant_id`,`id`),
  KEY `ix_customer_guarantors_customer_id` (`tenant_id`,`customer_id`),
  CONSTRAINT `fk_customer_guarantors_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_guarantors_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_customer_guarantors_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='People who stand for a customer, recorded at registration'
SQL];
$steps[] = ['Mark the guarantee fund product', !$column('savings_products', 'is_guarantee_fund'), 'ALTER TABLE savings_products ADD COLUMN is_guarantee_fund TINYINT(1) NOT NULL DEFAULT 0 AFTER category'];
$steps[] = ['Add the GF percentage of loan products', !$column('loan_products', 'gf_percent'), 'ALTER TABLE loan_products ADD COLUMN gf_percent DECIMAL(9,6) NULL DEFAULT NULL AFTER rebate_percent, ADD CONSTRAINT ck_loan_products_gf CHECK (gf_percent IS NULL OR (gf_percent >= 0 AND gf_percent <= 100))'];
$steps[] = ['Add dates, frequency, area and GF to loan applications', !$column('loan_applications', 'gf_required'), "ALTER TABLE loan_applications ADD COLUMN applied_on DATE NULL DEFAULT NULL AFTER requested_term, ADD COLUMN repayment_frequency ENUM('monthly','daily','weekly','biweekly','quarterly','bullet') NULL DEFAULT NULL AFTER applied_on, ADD COLUMN first_repayment_on DATE NULL DEFAULT NULL AFTER repayment_frequency, ADD COLUMN last_repayment_on DATE NULL DEFAULT NULL AFTER first_repayment_on, ADD COLUMN gf_percent DECIMAL(9,6) NULL DEFAULT NULL AFTER last_repayment_on, ADD COLUMN gf_required DECIMAL(19,4) NOT NULL DEFAULT 0 AFTER gf_percent, ADD COLUMN monthly_expenses DECIMAL(19,4) NULL DEFAULT NULL AFTER existing_debt, ADD COLUMN other_repayments DECIMAL(19,4) NULL DEFAULT NULL AFTER monthly_expenses, ADD COLUMN officer_comment VARCHAR(1000) NULL DEFAULT NULL AFTER other_repayments, ADD COLUMN area_id BIGINT UNSIGNED NULL DEFAULT NULL AFTER employment_details, ADD CONSTRAINT fk_loan_applications_area_id FOREIGN KEY (tenant_id, area_id) REFERENCES areas (tenant_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT"];
$steps[] = ['Add the picture and work of guarantors', !$column('loan_guarantors', 'photo_path'), 'ALTER TABLE loan_guarantors ADD COLUMN occupation VARCHAR(100) NULL DEFAULT NULL AFTER relationship, ADD COLUMN workplace VARCHAR(150) NULL DEFAULT NULL AFTER occupation, ADD COLUMN photo_path VARCHAR(255) NULL DEFAULT NULL AFTER workplace, ADD COLUMN customer_guarantor_id BIGINT UNSIGNED NULL DEFAULT NULL AFTER photo_path, ADD CONSTRAINT fk_loan_guarantors_customer_guarantor_id FOREIGN KEY (tenant_id, customer_guarantor_id) REFERENCES customer_guarantors (tenant_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT'];
$steps[] = ['Let the GF pay a loan', !str_contains((string) $one("SELECT column_type FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'loan_repayments' AND column_name = 'method'"), "'gf'"), "ALTER TABLE loan_repayments MODIFY COLUMN method ENUM('cash','savings','bank','mobile_money','gf') NOT NULL"];
$steps[] = ['Add the checks of deposits', !$column('deposit_reconciliations', 'id'), <<<'SQL'
CREATE TABLE `deposit_reconciliations` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `savings_transaction_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `loan_repayment_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `result` ENUM('matched','problem') NOT NULL,
  `note` VARCHAR(500) NULL DEFAULT NULL,
  `checked_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_deposit_reconciliations_tenant_row` (`tenant_id`,`id`),
  KEY `ix_deposit_reconciliations_savings_transaction_id` (`tenant_id`,`savings_transaction_id`),
  KEY `ix_deposit_reconciliations_loan_repayment_id` (`tenant_id`,`loan_repayment_id`),
  CONSTRAINT `fk_deposit_reconciliations_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_deposit_reconciliations_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_deposit_reconciliations_savings_transaction_id` FOREIGN KEY (`tenant_id`,`savings_transaction_id`) REFERENCES `savings_transactions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_deposit_reconciliations_loan_repayment_id` FOREIGN KEY (`tenant_id`,`loan_repayment_id`) REFERENCES `loan_repayments` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_deposit_reconciliations_checked_by` FOREIGN KEY (`tenant_id`,`checked_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_deposit_reconciliations_item` CHECK ((savings_transaction_id IS NULL) <> (loan_repayment_id IS NULL)),
  CONSTRAINT `ck_deposit_reconciliations_note` CHECK (result <> 'problem' OR note IS NOT NULL)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Checks of customer deposits against receipts and cash. The latest row counts'
SQL];
$steps[] = ['Protect the checks of deposits against change', (int) $one("SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE() AND trigger_name = 'trg_deposit_reconciliations_bu'") === 0, <<<'SQL'
CREATE TRIGGER trg_deposit_reconciliations_bu BEFORE UPDATE ON `deposit_reconciliations` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: deposit_reconciliations is append-only';
END
SQL];
$steps[] = ['Protect the checks of deposits against removal', (int) $one("SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE() AND trigger_name = 'trg_deposit_reconciliations_bd'") === 0, <<<'SQL'
CREATE TRIGGER trg_deposit_reconciliations_bd BEFORE DELETE ON `deposit_reconciliations` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: deposit_reconciliations is append-only';
END
SQL];
$steps[] = ['Add the permissions for areas and deposit reconciliation', $one("SELECT id FROM permissions WHERE code = 'deposit_checks.create'") === false, "INSERT IGNORE INTO permissions (code, module, action, scope, description) VALUES ('areas.view','areas','view','tenant','View: areas'), ('areas.edit','areas','edit','tenant','Edit: areas'), ('deposit_checks.view','deposit_checks','view','tenant','View: deposit reconciliation'), ('deposit_checks.create','deposit_checks','create','tenant','Create: deposit reconciliation')"];
foreach (['general_manager' => ['areas.view', 'areas.edit', 'deposit_checks.view', 'deposit_checks.create'], 'accountant' => ['deposit_checks.view', 'deposit_checks.create'], 'cashier' => ['deposit_checks.view', 'deposit_checks.create']] as $role => $codes) { $in = "'" . implode("','", $codes) . "'"; $steps[] = ["Roles that exist: $role may use " . implode(', ', $codes), !$has('1.3.0'), "INSERT IGNORE INTO role_permissions (tenant_id, role_id, permission_id) SELECT r.tenant_id, r.id, p.id FROM roles r JOIN permissions p ON p.code IN ($in) WHERE r.code = '$role'"]; }
// Institutions registered from now on start with three roles: General Manager, Accountant and Officer. Roles that already exist are not removed.
$steps[] = ['New institutions: take away the old starting roles', !$has('1.3.0'), 'DELETE FROM role_template_permissions'];
$steps[] = ['New institutions: clear the list of starting roles', !$has('1.3.0'), 'DELETE FROM role_templates'];
$steps[] = ['New institutions: three starting roles, part 1', !$has('1.3.0'), <<<'SQL'
INSERT INTO `role_templates` (`code`,`name`,`description`,`default_scope`) VALUES
('general_manager','General Manager','Approves loans, customers and accounting requests; manages areas, staff and settings','tenant'),
('accountant','Accountant','Accounts, journals, periods, statements, cash funding and deposit reconciliation','tenant'),
('cashier','Officer','Customers, loan applications, GF deposits, loan repayments, own PAR and deposit reconciliation','tenant')
SQL];
$steps[] = ['New institutions: three starting roles, part 2', !$has('1.3.0'), <<<'SQL'
INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.scope = 'tenant' AND p.module NOT IN ('savings_products','savings_interest','susu_products','susu_accounts','susu_collections','susu_payouts','routes','remittances','fixed_deposits','agents','agent_services','agent_settlements')
 AND p.code NOT IN ('savings_accounts.create','savings_accounts.close','savings_transactions.deposit','savings_transactions.withdraw','savings_transactions.transfer','savings_transactions.charge','loan_applications.create','loan_applications.assess','loans.repay','loans.disburse','teller_sessions.open','teller_sessions.close','savings_transactions.reverse','loans.charge','loans.restructure','loans.write_off','loans.reverse','cash.transfer','cash.reverse','expenses.create','expenses.post','expenses.reverse','other_income.create','other_income.post','other_income.reverse','budgets.create','budgets.edit','payments.create','journals.create','journals.post','journals.reverse')
WHERE r.code = 'general_manager'
SQL];
$steps[] = ['New institutions: three starting roles, part 3', !$has('1.3.0'), <<<'SQL'
INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','approvals.view','customers.view','savings_accounts.view','savings_transactions.view','loan_applications.view','loans.view','loans.disburse','loans.charge','loans.restructure','loans.write_off','loans.reverse','savings_transactions.reverse','tellers.view','teller_sessions.view','teller_sessions.approve','cash.view','cash.transfer','accounts.view','accounts.create','accounts.edit','gl_mappings.view','gl_mappings.edit','journals.view','journals.create','journals.approve','journals.post','journals.reverse','journals.export','periods.view','periods.create','periods.close','bank_accounts.view','bank_accounts.create','bank_accounts.edit','reconciliations.view','reconciliations.create','reconciliations.approve','expenses.view','expenses.create','expenses.post','expenses.reverse','expenses.export','other_income.view','other_income.create','other_income.post','other_income.reverse','budgets.view','budgets.create','budgets.edit','payments.view','payments.create','payments.reconcile','payments.export','deposit_checks.view','deposit_checks.create','reports_customers.view','reports_customers.export','reports_savings.view','reports_savings.export','reports_loans.view','reports_loans.export','reports_cash.view','reports_cash.export','reports_financial.view','reports_financial.export','support.view')
WHERE r.code = 'accountant'
SQL];
$steps[] = ['New institutions: three starting roles, part 4', !$has('1.3.0'), <<<'SQL'
INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','customers.view','customers.create','customers.edit','kyc.view','kyc.upload','customer_notes.view','customer_notes.create','loan_products.view','loan_applications.view','loan_applications.create','loan_applications.edit','loan_applications.assess','loans.view','loans.repay','loans.disburse','loan_collateral.view','loan_collateral.create','loan_collateral.edit','loan_recovery.view','loan_recovery.create','savings_accounts.view','savings_transactions.view','savings_transactions.deposit','savings_transactions.withdraw','savings_transactions.reverse','loans.reverse','teller_sessions.view','teller_sessions.open','teller_sessions.close','cash.view','payments.view','payments.create','deposit_checks.view','deposit_checks.create','reports_loans.view','reports_loans.export','support.view')
WHERE r.code = 'cashier'
SQL];
// A guarantee fund for each institution: its ledger account, product and mapping. Then two account numbers for each customer.
$steps[] = ['Add the GF ledger account to the starter chart', $one("SELECT id FROM gl_account_templates WHERE code = '2115'") === false, "INSERT INTO gl_account_templates (code, name, account_type, normal_side, parent_code, is_header, is_control, cash_flow_category) VALUES ('2115','Customer guarantee fund (GF)','liability','credit','2100',0,1,'operating')"];
$steps[] = ['Add the GF ledger account to each institution', !$has('1.3.0'), "INSERT INTO gl_accounts (tenant_id, code, name, account_type, normal_side, parent_id, is_header, is_control, cash_flow_category) SELECT t.id, IF(EXISTS (SELECT 1 FROM gl_accounts x WHERE x.tenant_id = t.id AND x.code = '2115'), '2115-GF', '2115'), 'Customer guarantee fund (GF)', 'liability', 'credit', (SELECT p.id FROM gl_accounts p WHERE p.tenant_id = t.id AND p.code = '2100' AND p.is_header = 1), 0, 1, 'operating' FROM tenants t WHERE NOT EXISTS (SELECT 1 FROM gl_accounts x WHERE x.tenant_id = t.id AND x.name = 'Customer guarantee fund (GF)')"];
$steps[] = ['Add the GF product to each institution', !$has('1.3.0'), "INSERT INTO savings_products (tenant_id, code, name, category, is_guarantee_fund, currency, interest_method, interest_frequency) SELECT s.tenant_id, IF(EXISTS (SELECT 1 FROM savings_products x WHERE x.tenant_id = s.tenant_id AND x.code = 'GF'), 'GF-LOANS', 'GF'), 'Guarantee fund (GF)', 'special', 1, s.currency, 'none', 'none' FROM tenant_settings s WHERE NOT EXISTS (SELECT 1 FROM savings_products x WHERE x.tenant_id = s.tenant_id AND x.is_guarantee_fund = 1)"];
$steps[] = ['Send GF money to its own ledger account', !$has('1.3.0'), "INSERT INTO gl_mappings (tenant_id, mapping_key_id, gl_account_id, savings_product_id, effective_from) SELECT p.tenant_id, k.id, a.id, p.id, s.business_date FROM savings_products p JOIN tenant_settings s ON s.tenant_id = p.tenant_id JOIN gl_mapping_keys k ON k.mapping_key = 'savings.control' JOIN gl_accounts a ON a.tenant_id = p.tenant_id AND a.name = 'Customer guarantee fund (GF)' WHERE p.is_guarantee_fund = 1 AND NOT EXISTS (SELECT 1 FROM gl_mappings m WHERE m.tenant_id = p.tenant_id AND m.savings_product_id = p.id)"];
$steps[] = ['Give each customer a loan repayment account number', !$has('1.3.0'), "UPDATE customers c JOIN (SELECT id, ROW_NUMBER() OVER (PARTITION BY tenant_id ORDER BY id) AS n FROM customers) x ON x.id = c.id SET c.loan_account_number = CAST(100000000999 + x.n AS CHAR), c.updated_at = c.updated_at WHERE c.loan_account_number IS NULL"];
$steps[] = ['Give each customer a GF account', !$has('1.3.0'), "INSERT INTO savings_accounts (tenant_id, branch_id, account_number, customer_id, savings_product_id, account_name, currency, status, opened_on, closed_on) SELECT c.tenant_id, c.branch_id, CAST(100000000000 + CAST(c.loan_account_number AS UNSIGNED) AS CHAR), c.id, p.id, c.display_name, p.currency, IF(c.status = 'closed', 'closed', 'active'), s.business_date, IF(c.status = 'closed', s.business_date, NULL) FROM customers c JOIN savings_products p ON p.tenant_id = c.tenant_id AND p.is_guarantee_fund = 1 JOIN tenant_settings s ON s.tenant_id = c.tenant_id WHERE NOT EXISTS (SELECT 1 FROM savings_accounts a WHERE a.tenant_id = c.tenant_id AND a.customer_id = c.id AND a.savings_product_id = p.id)"];
$steps[] = ['Continue the account numbers after the last customer', !$has('1.3.0'), "INSERT INTO number_sequences (tenant_id, sequence_key, prefix, pad_length, next_value) SELECT tenant_id, 'customer_account', '', 0, COUNT(*) + 1 FROM customers GROUP BY tenant_id ON DUPLICATE KEY UPDATE next_value = GREATEST(next_value, VALUES(next_value))"];
$steps[] = ['Record schema version 1.3.0', !$has('1.3.0'), "INSERT INTO schema_versions (version, description) VALUES ('1.3.0', 'Guarantee fund, areas, guarantors and deposit reconciliation')"];
// Version 1.3.1: the call over report.
$steps[] = ['Add the table for what each officer sent to the bank', !$column('cashier_bankings', 'id'), <<<'SQL'
CREATE TABLE `cashier_bankings` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `user_id` BIGINT UNSIGNED NOT NULL,
  `business_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL,
  `bank_reference` VARCHAR(80) NULL DEFAULT NULL,
  `note` VARCHAR(300) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_cashier_bankings_tenant_row` (`tenant_id`,`id`),
  KEY `ix_cashier_bankings_day` (`tenant_id`,`business_date`,`user_id`),
  CONSTRAINT `fk_cashier_bankings_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cashier_bankings_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cashier_bankings_user_id` FOREIGN KEY (`tenant_id`,`user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cashier_bankings_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_cashier_bankings_amount` CHECK (amount >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='What each officer sent to the bank for a day, for the call over report. A check only, it moves no money. The latest row counts'
SQL];
$steps[] = ['Keep those records unchanged, part 1', (int) $one("SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE() AND trigger_name = 'trg_cashier_bankings_bu'") === 0, <<<'SQL'
CREATE TRIGGER trg_cashier_bankings_bu BEFORE UPDATE ON `cashier_bankings` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cashier_bankings is append-only';
END
SQL];
$steps[] = ['Keep those records unchanged, part 2', (int) $one("SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE() AND trigger_name = 'trg_cashier_bankings_bd'") === 0, <<<'SQL'
CREATE TRIGGER trg_cashier_bankings_bd BEFORE DELETE ON `cashier_bankings` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cashier_bankings is append-only';
END
SQL];
$steps[] = ['Record schema version 1.3.1', !$has('1.3.1'), "INSERT INTO schema_versions (version, description) VALUES ('1.3.1', 'Call over report: what each officer sent to the bank')"];

// Version 1.3.2: officers take the cash to the bank and give the slip to the accountant. Amounts noted under 1.3.1 moved no money, so they count as cancelled.
$steps[] = ['Add the bank, the slip and the decision to what officers sent to the bank', !$column('cashier_bankings', 'status'), <<<'SQL'
ALTER TABLE `cashier_bankings`
  ADD COLUMN `reference` VARCHAR(40) NULL DEFAULT NULL,
  ADD COLUMN `cash_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  ADD COLUMN `bank_account_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  ADD COLUMN `slip_path` VARCHAR(255) NULL DEFAULT NULL,
  ADD COLUMN `status` ENUM('waiting','received','refused','cancelled') NOT NULL DEFAULT 'cancelled',
  ADD COLUMN `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  ADD COLUMN `decided_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  ADD COLUMN `decided_at` DATETIME NULL DEFAULT NULL,
  ADD COLUMN `decision_note` VARCHAR(500) NULL DEFAULT NULL,
  ADD UNIQUE KEY `uq_cashier_bankings_reference` (`tenant_id`,`reference`),
  ADD CONSTRAINT `fk_cashier_bankings_cash_account_id` FOREIGN KEY (`tenant_id`,`cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  ADD CONSTRAINT `fk_cashier_bankings_bank_account_id` FOREIGN KEY (`tenant_id`,`bank_account_id`) REFERENCES `bank_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  ADD CONSTRAINT `fk_cashier_bankings_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  ADD CONSTRAINT `fk_cashier_bankings_decided_by` FOREIGN KEY (`tenant_id`,`decided_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  COMMENT='Cash an officer took to the bank, for the day it was entered. The accountant receives the slip; then it leaves the till'
SQL];
$steps[] = ['Let new ones wait for the accountant', !$has('1.3.2'), "ALTER TABLE cashier_bankings ALTER COLUMN status SET DEFAULT 'waiting'"];
$steps[] = ['Change the protection of those records, part 1', !$has('1.3.2'), 'DROP TRIGGER IF EXISTS trg_cashier_bankings_bu'];
$steps[] = ['Change the protection of those records, part 2', !$has('1.3.2'), <<<'SQL'
CREATE TRIGGER trg_cashier_bankings_bu BEFORE UPDATE ON `cashier_bankings` FOR EACH ROW
BEGIN
  IF OLD.status <> 'waiting' OR NEW.status NOT IN ('received','refused','cancelled') OR NOT (OLD.`id` <=> NEW.`id`
      AND OLD.`tenant_id` <=> NEW.`tenant_id`
      AND OLD.`branch_id` <=> NEW.`branch_id`
      AND OLD.`user_id` <=> NEW.`user_id`
      AND OLD.`business_date` <=> NEW.`business_date`
      AND OLD.`currency` <=> NEW.`currency`
      AND OLD.`amount` <=> NEW.`amount`
      AND OLD.`bank_reference` <=> NEW.`bank_reference`
      AND OLD.`note` <=> NEW.`note`
      AND OLD.`created_by` <=> NEW.`created_by`
      AND OLD.`created_at` <=> NEW.`created_at`
      AND OLD.`reference` <=> NEW.`reference`
      AND OLD.`cash_account_id` <=> NEW.`cash_account_id`
      AND OLD.`bank_account_id` <=> NEW.`bank_account_id`
      AND OLD.`slip_path` <=> NEW.`slip_path`) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a bank deposit can only be received, refused or cancelled once';
  END IF;
  IF NEW.status = 'received' AND NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a received bank deposit needs a posted journal';
  END IF;
END
SQL];
$steps[] = ['Record schema version 1.3.2', !$has('1.3.2'), "INSERT INTO schema_versions (version, description) VALUES ('1.3.2', 'Cash that officers take to the bank, with the slip for the accountant')"];

// Version 1.3.3: the bank slip comes first and shows GF and loan repayments, to compare with the entries. Older slips keep only their total.
$steps[] = ['Add GF and loan repayments to the bank slips', !$column('cashier_bankings', 'gf_amount'), <<<'SQL'
ALTER TABLE `cashier_bankings`
  ADD COLUMN `gf_amount` DECIMAL(19,4) NULL DEFAULT NULL AFTER `amount`,
  ADD COLUMN `loan_amount` DECIMAL(19,4) NULL DEFAULT NULL AFTER `gf_amount`,
  ADD CONSTRAINT `ck_cashier_bankings_parts` CHECK (gf_amount IS NULL OR (gf_amount >= 0 AND loan_amount >= 0 AND amount = gf_amount + loan_amount)),
  COMMENT='Collections an officer took to the bank, from the bank slip: GF and loan repayments. The accountant confirms it when the entries of the day are equal'
SQL];
$steps[] = ['Protect the new amounts too, part 1', !$has('1.3.3'), 'DROP TRIGGER IF EXISTS trg_cashier_bankings_bu'];
$steps[] = ['Protect the new amounts too, part 2', !$has('1.3.3'), <<<'SQL'
CREATE TRIGGER trg_cashier_bankings_bu BEFORE UPDATE ON `cashier_bankings` FOR EACH ROW
BEGIN
  IF OLD.status <> 'waiting' OR NEW.status NOT IN ('received','refused','cancelled') OR NOT (OLD.`id` <=> NEW.`id`
      AND OLD.`tenant_id` <=> NEW.`tenant_id`
      AND OLD.`branch_id` <=> NEW.`branch_id`
      AND OLD.`user_id` <=> NEW.`user_id`
      AND OLD.`business_date` <=> NEW.`business_date`
      AND OLD.`currency` <=> NEW.`currency`
      AND OLD.`amount` <=> NEW.`amount`
      AND OLD.`gf_amount` <=> NEW.`gf_amount`
      AND OLD.`loan_amount` <=> NEW.`loan_amount`
      AND OLD.`bank_reference` <=> NEW.`bank_reference`
      AND OLD.`note` <=> NEW.`note`
      AND OLD.`created_by` <=> NEW.`created_by`
      AND OLD.`created_at` <=> NEW.`created_at`
      AND OLD.`reference` <=> NEW.`reference`
      AND OLD.`cash_account_id` <=> NEW.`cash_account_id`
      AND OLD.`bank_account_id` <=> NEW.`bank_account_id`
      AND OLD.`slip_path` <=> NEW.`slip_path`) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a bank deposit can only be received, refused or cancelled once';
  END IF;
  IF NEW.status = 'received' AND NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a received bank deposit needs a posted journal';
  END IF;
END
SQL];
$steps[] = ['Record schema version 1.3.3', !$has('1.3.3'), "INSERT INTO schema_versions (version, description) VALUES ('1.3.3', 'Bank slips show GF and loan repayments, to compare with the entries of the day')"];

// Version 1.3.4: customers' balances are compared with their cards. All three roles add customers and apply for loans; the accountant approves loans too.
$steps[] = ['Add the checks of customer balances', !$column('balance_checks', 'id'), <<<'SQL'
CREATE TABLE `balance_checks` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `business_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `gf_system` DECIMAL(19,4) NOT NULL,
  `gf_card` DECIMAL(19,4) NULL DEFAULT NULL,
  `loan_system` DECIMAL(19,4) NOT NULL,
  `loan_card` DECIMAL(19,4) NULL DEFAULT NULL,
  `result` ENUM('equal','differs') NOT NULL,
  `note` VARCHAR(500) NULL DEFAULT NULL,
  `checked_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_balance_checks_tenant_row` (`tenant_id`,`id`),
  KEY `ix_balance_checks_customer_id` (`tenant_id`,`customer_id`,`id`),
  CONSTRAINT `fk_balance_checks_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_balance_checks_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_balance_checks_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_balance_checks_checked_by` FOREIGN KEY (`tenant_id`,`checked_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_balance_checks_card` CHECK ((gf_card IS NOT NULL OR loan_card IS NOT NULL) AND COALESCE(gf_card, 0) >= 0 AND COALESCE(loan_card, 0) >= 0),
  CONSTRAINT `ck_balance_checks_result` CHECK ((COALESCE(gf_card, gf_system) = gf_system AND COALESCE(loan_card, loan_system) = loan_system) = (result = 'equal'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Balances of a customer compared with the card of the customer. The latest row counts'
SQL];
foreach (['bu' => 'UPDATE', 'bd' => 'DELETE'] as $k => $on) { $steps[] = ["Protect the checks of customer balances: $on", (int) $one("SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE() AND trigger_name = 'trg_balance_checks_$k'") === 0, "CREATE TRIGGER trg_balance_checks_$k BEFORE $on ON `balance_checks` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: balance_checks is append-only';
END"]; }
foreach (['general_manager' => ['loan_applications.create', 'loan_applications.assess', 'savings_transactions.reverse', 'loans.reverse'], 'accountant' => ['customers.create', 'customers.edit', 'kyc.view', 'kyc.upload', 'customer_notes.view', 'customer_notes.create', 'loan_products.view', 'loan_applications.create', 'loan_applications.edit', 'loan_applications.assess', 'loan_applications.approve', 'loans.approve', 'approvals.approve', 'loan_collateral.view', 'loan_collateral.create', 'loan_collateral.edit', 'loan_recovery.view', 'loan_recovery.create']] as $role => $codes) {
    $in = "'" . implode("','", $codes) . "'"; $list = implode(', ', $codes);
    $steps[] = ["New institutions: $role may also use $list", !$has('1.3.4'), "INSERT IGNORE INTO role_template_permissions (role_template_id, permission_id) SELECT r.id, p.id FROM role_templates r JOIN permissions p ON p.code IN ($in) WHERE r.code = '$role'"];
    $steps[] = ["Roles that exist: $role may also use $list", !$has('1.3.4'), "INSERT IGNORE INTO role_permissions (tenant_id, role_id, permission_id) SELECT r.tenant_id, r.id, p.id FROM roles r JOIN permissions p ON p.code IN ($in) WHERE r.code = '$role'"];
}
$steps[] = ['Loans that the General Manager approves can be approved by the accountant too', !$has('1.3.4'), "UPDATE loan_product_stages s JOIN roles r ON r.tenant_id = s.tenant_id AND r.id = s.role_id AND r.code = 'general_manager' SET s.role_id = NULL, s.name = IF(s.name = 'General Manager approval', 'Loan approval', s.name)"];
$steps[] = ['Record schema version 1.3.4', !$has('1.3.4'), "INSERT INTO schema_versions (version, description) VALUES ('1.3.4', 'Customer balances reconciled with their cards; the accountant approves loans too')"];

// Version 1.3.5: collections come in cash only, from the officer or the agent of the area. All three roles approve KYC.
$steps[] = ['Areas may have an agent beside the officer', !$has('1.3.5') && !$column('areas', 'agent_user_id'), 'ALTER TABLE `areas` ADD COLUMN `agent_user_id` BIGINT UNSIGNED NULL DEFAULT NULL AFTER `cashier_user_id`, ADD CONSTRAINT `fk_areas_agent_user_id` FOREIGN KEY (`tenant_id`,`agent_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT'];
$steps[] = ['Describe the areas', !$has('1.3.5'), "ALTER TABLE `areas` COMMENT = 'Areas where the institution works, each with its officer and agent'"];
$steps[] = ['Describe the collections that officers hand in', !$has('1.3.5'), "ALTER TABLE `cashier_bankings` COMMENT = 'Collections an officer handed in: GF and loan repayments. The accountant confirmed them against the entries of the day. Older rows may be bank slips'"];
foreach (['accountant', 'cashier'] as $role) {
    $steps[] = ["New institutions: $role may also approve KYC", !$has('1.3.5'), "INSERT IGNORE INTO role_template_permissions (role_template_id, permission_id) SELECT r.id, p.id FROM role_templates r JOIN permissions p ON p.code = 'kyc.review' WHERE r.code = '$role'"];
    $steps[] = ["Roles that exist: $role may also approve KYC", !$has('1.3.5'), "INSERT IGNORE INTO role_permissions (tenant_id, role_id, permission_id) SELECT r.tenant_id, r.id, p.id FROM roles r JOIN permissions p ON p.code = 'kyc.review' WHERE r.code = '$role'"];
}
$steps[] = ['Record schema version 1.3.5', !$has('1.3.5'), "INSERT INTO schema_versions (version, description) VALUES ('1.3.5', 'Collections in cash only, by the officer or agent of the area; everyone approves KYC')"];

// Version 1.3.6: the General Manager may accept that cash of an officer is missing, with a written reason.
$steps[] = ['Add the missing cash to what officers hand in', !$column('cashier_bankings', 'shortage'), 'ALTER TABLE `cashier_bankings` ADD COLUMN `shortage` DECIMAL(19,4) NOT NULL DEFAULT 0 AFTER `loan_amount`, ADD CONSTRAINT `ck_cashier_bankings_shortage` CHECK (shortage >= 0 AND shortage <= amount AND (shortage = 0 OR decision_note IS NOT NULL))'];
$steps[] = ['Protect the missing cash too, part 1', !$has('1.3.6'), 'DROP TRIGGER IF EXISTS trg_cashier_bankings_bu'];
$steps[] = ['Protect the missing cash too, part 2', !$has('1.3.6'), <<<'SQL'
CREATE TRIGGER trg_cashier_bankings_bu BEFORE UPDATE ON `cashier_bankings` FOR EACH ROW
BEGIN
  IF OLD.status <> 'waiting' OR NEW.status NOT IN ('received','refused','cancelled') OR NOT (OLD.`id` <=> NEW.`id`
      AND OLD.`tenant_id` <=> NEW.`tenant_id`
      AND OLD.`branch_id` <=> NEW.`branch_id`
      AND OLD.`user_id` <=> NEW.`user_id`
      AND OLD.`business_date` <=> NEW.`business_date`
      AND OLD.`currency` <=> NEW.`currency`
      AND OLD.`amount` <=> NEW.`amount`
      AND OLD.`gf_amount` <=> NEW.`gf_amount`
      AND OLD.`loan_amount` <=> NEW.`loan_amount`
      AND OLD.`shortage` <=> NEW.`shortage`
      AND OLD.`bank_reference` <=> NEW.`bank_reference`
      AND OLD.`note` <=> NEW.`note`
      AND OLD.`created_by` <=> NEW.`created_by`
      AND OLD.`created_at` <=> NEW.`created_at`
      AND OLD.`reference` <=> NEW.`reference`
      AND OLD.`cash_account_id` <=> NEW.`cash_account_id`
      AND OLD.`bank_account_id` <=> NEW.`bank_account_id`
      AND OLD.`slip_path` <=> NEW.`slip_path`) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a bank deposit can only be received, refused or cancelled once';
  END IF;
  IF NEW.status = 'received' AND NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a received bank deposit needs a posted journal';
  END IF;
END
SQL];
$steps[] = ['Record schema version 1.3.6', !$has('1.3.6'), "INSERT INTO schema_versions (version, description) VALUES ('1.3.6', 'Missing cash of an officer, accepted by the General Manager with a reason')"];

// Version 1.3.7: only staff use KUDIX, and customers get an SMS on their birthday and at no other time. Nothing is deleted: old sign-ins and messages stay as history.
$new = !$has('1.3.7');
$steps[] = ['Close the online sign-ins of customers', $new, "UPDATE customer_portal_users SET status = 'archived' WHERE status <> 'archived'"];
$steps[] = ['End open sessions of customers', $new, "UPDATE auth_sessions SET revoked_at = UTC_TIMESTAMP(), revoke_reason = 'customer sign-in removed' WHERE account_type = 'customer' AND revoked_at IS NULL"];
$steps[] = ['Use up links and codes sent to customers', $new, "UPDATE auth_tokens SET used_at = UTC_TIMESTAMP() WHERE account_type = 'customer' AND used_at IS NULL"];
$steps[] = ['Take customer sign-in and phone banking out of the plans', $new, "UPDATE plan_limits SET is_enabled = 0 WHERE limit_type = 'module' AND limit_key IN ('customer_portal','ussd')"];
$steps[] = ['Switch off phone banking connections', $new, "UPDATE tenant_integrations i JOIN payment_providers p ON p.id = i.provider_id SET i.is_active = 0 WHERE p.category = 'ussd'"];
$steps[] = ['Switch off the phone banking provider', $new, "UPDATE payment_providers SET is_active = 0 WHERE category = 'ussd'"];
$steps[] = ['Switch off every customer message except the birthday wish', $new, "UPDATE message_templates SET is_active = 0 WHERE event_code NOT IN ('customer.birthday','staff.birthday')"];
$steps[] = ['Hold back waiting customer messages that are not birthday wishes', $new, "UPDATE message_logs SET status = 'suppressed', next_attempt_at = NULL, provider_response = 'Customers get birthday wishes only' WHERE customer_id IS NOT NULL AND status = 'queued' AND COALESCE(dedupe_key, '') NOT LIKE 'customer.birthday:%'"];
$steps[] = ['Take the customer area out of the assistant settings', $new, "UPDATE platform_settings SET setting_value = COALESCE(NULLIF(TRIM(BOTH ',' FROM REPLACE(CONCAT(',', setting_value, ','), ',customer,', ',')), ''), 'none') WHERE setting_key = 'assistant_areas'"];
$steps[] = ['Record schema version 1.3.7', $new, "INSERT INTO schema_versions (version, description) VALUES ('1.3.7', 'No online access for customers; customers get an SMS on their birthday only')"];

// Version 1.3.8: the guarantee fund (GF) is called guaranteed fund. Only the standard names change: a name the institution chose stays, and so does the text of old entries.
$new = !$has('1.3.8');
$steps[] = ['Rename the product to Guaranteed fund', $new, "UPDATE savings_products SET name = 'Guaranteed fund' WHERE is_guarantee_fund = 1 AND name = 'Guarantee fund (GF)'"];
$steps[] = ['Rename the ledger account to Customer guaranteed fund', $new, "UPDATE gl_accounts SET name = 'Customer guaranteed fund' WHERE name = 'Customer guarantee fund (GF)'"];
$steps[] = ['Rename the ledger account in the starter chart', $new, "UPDATE gl_account_templates SET name = 'Customer guaranteed fund' WHERE name = 'Customer guarantee fund (GF)'"];
$steps[] = ['Use the new name in the description of the officer role', $new, "UPDATE roles SET description = REPLACE(description, 'GF deposits', 'guaranteed fund deposits') WHERE description = 'Customers, loan applications, GF deposits, loan repayments, own PAR and deposit reconciliation'"];
$steps[] = ['Use the new name in the starter roles', $new, "UPDATE role_templates SET description = REPLACE(description, 'GF deposits', 'guaranteed fund deposits') WHERE description LIKE '%GF deposits%'"];
$steps[] = ['Record schema version 1.3.8', $new, "INSERT INTO schema_versions (version, description) VALUES ('1.3.8', 'The guarantee fund is called guaranteed fund')"];

// Version 1.4.0: loans to groups, the fee that is paid before a loan is applied for, and the transfer of wrong entries.
$new = !$has('1.4.0');
$steps[] = ['Add the loans of groups', (int) $one("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'group_loans'") === 0, <<<'SQL'
CREATE TABLE `group_loans` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `loan_product_id` BIGINT UNSIGNED NOT NULL,
  `requested_amount` DECIMAL(19,4) NOT NULL,
  `approved_amount` DECIMAL(19,4) NULL DEFAULT NULL,
  `applied_on` DATE NOT NULL,
  `purpose` VARCHAR(255) NOT NULL,
  `fee_required` DECIMAL(19,4) NULL DEFAULT NULL,
  `fee_used` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('in_review','approved','returned','rejected','withdrawn') NOT NULL DEFAULT 'in_review',
  `decision_note` VARCHAR(500) NULL DEFAULT NULL,
  `decided_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `decided_at` DATETIME NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_group_loans_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_group_loans_reference` (`tenant_id`,`reference`),
  KEY `ix_group_loans_customer_id_status` (`tenant_id`,`customer_id`,`status`),
  CONSTRAINT `fk_group_loans_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_group_loans_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_group_loans_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_group_loans_loan_product_id` FOREIGN KEY (`tenant_id`,`loan_product_id`) REFERENCES `loan_products` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_group_loans_decided_by` FOREIGN KEY (`tenant_id`,`decided_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_group_loans_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_group_loans_amount` CHECK (requested_amount > 0 AND fee_used >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Loans asked for by a group: one application and one loan for each member who borrows'
SQL];
$steps[] = ['Link applications to a group loan and keep the fee they used', !$column('loan_applications', 'group_loan_id'), <<<'SQL'
ALTER TABLE `loan_applications`
  ADD COLUMN `group_loan_id` BIGINT UNSIGNED NULL DEFAULT NULL AFTER `gf_required`,
  ADD COLUMN `fee_required` DECIMAL(19,4) NULL DEFAULT NULL AFTER `group_loan_id`,
  ADD COLUMN `fee_used` DECIMAL(19,4) NOT NULL DEFAULT 0 AFTER `fee_required`,
  ADD CONSTRAINT `fk_loan_applications_group_loan_id` FOREIGN KEY (`tenant_id`,`group_loan_id`) REFERENCES `group_loans` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
SQL];
$steps[] = ['Allow a fee that is paid before the application', $new, <<<'SQL'
ALTER TABLE `fee_definitions` MODIFY COLUMN `collection` ENUM('immediate','before_application','deduct_at_disbursement','upfront','spread_over_instalments') NOT NULL DEFAULT 'immediate'
SQL];
$steps[] = ['Room for the receipts of a whole group', $new, <<<'SQL'
ALTER TABLE `idempotency_keys` MODIFY COLUMN `result_reference` VARCHAR(4000) NULL DEFAULT NULL
SQL];
$steps[] = ['Allow repayments that were moved from a wrong entry', $new, <<<'SQL'
ALTER TABLE `loan_repayments` MODIFY COLUMN `method` ENUM('cash','savings','bank','mobile_money','gf','transfer') NOT NULL
SQL];
$steps[] = ['Add the payments of the processing and application fee', (int) $one("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'loan_fee_payments'") === 0, <<<'SQL'
CREATE TABLE `loan_fee_payments` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled') NOT NULL DEFAULT 'initiated',
  `channel` ENUM('branch','field','agent','portal','mobile_money','bank','system') NOT NULL DEFAULT 'branch',
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_of_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reversal_reason` VARCHAR(500) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `approved_at` DATETIME NULL DEFAULT NULL,
  `posted_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `posted_at` DATETIME NULL DEFAULT NULL,
  `notes` VARCHAR(500) NULL DEFAULT NULL,
  `customer_id` BIGINT UNSIGNED NOT NULL,
  `method` ENUM('cash','transfer') NOT NULL DEFAULT 'cash',
  `teller_session_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_loan_fee_payments_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_loan_fee_payments_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_loan_fee_payments_reversal_of_id` (`tenant_id`,`reversal_of_id`),
  KEY `ix_loan_fee_payments_status_txn_date` (`tenant_id`,`status`,`txn_date`),
  KEY `ix_loan_fee_payments_customer_id` (`tenant_id`,`customer_id`),
  CONSTRAINT `fk_loan_fee_payments_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_reversal_of_id` FOREIGN KEY (`tenant_id`,`reversal_of_id`) REFERENCES `loan_fee_payments` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_approved_by` FOREIGN KEY (`tenant_id`,`approved_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_posted_by` FOREIGN KEY (`tenant_id`,`posted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_customer_id` FOREIGN KEY (`tenant_id`,`customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_loan_fee_payments_teller_session_id` FOREIGN KEY (`tenant_id`,`teller_session_id`) REFERENCES `teller_sessions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_loan_fee_payments_reversal` CHECK (reversal_of_id IS NULL OR reversal_reason IS NOT NULL),
  CONSTRAINT `ck_loan_fee_payments_posted` CHECK (status NOT IN ('posted','reversed') OR (journal_entry_id IS NOT NULL AND posted_at IS NOT NULL)),
  CONSTRAINT `ck_loan_fee_payments_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Processing and application fees paid into the loan repayment account before a loan is applied for'
SQL];
$steps[] = ['Protect the fee payments, bi', (int) $one("SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE() AND trigger_name = 'trg_loan_fee_payments_bi'") === 0, <<<'SQL'
CREATE TRIGGER trg_loan_fee_payments_bi BEFORE INSERT ON `loan_fee_payments` FOR EACH ROW
BEGIN
  IF NEW.status = 'reversed' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transaction cannot be created as reversed';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `loan_fee_payments` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END
SQL];
$steps[] = ['Protect the fee payments, bu', (int) $one("SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE() AND trigger_name = 'trg_loan_fee_payments_bu'") === 0, <<<'SQL'
CREATE TRIGGER trg_loan_fee_payments_bu BEFORE UPDATE ON `loan_fee_payments` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`customer_id` <=> NEW.`customer_id`
        AND OLD.`method` <=> NEW.`method`
        AND OLD.`teller_session_id` <=> NEW.`teller_session_id`
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `loan_fee_payments` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `loan_fee_payments` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END
SQL];
$steps[] = ['Protect the fee payments, bd', (int) $one("SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE() AND trigger_name = 'trg_loan_fee_payments_bd'") === 0, <<<'SQL'
CREATE TRIGGER trg_loan_fee_payments_bd BEFORE DELETE ON `loan_fee_payments` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: financial transactions cannot be deleted';
END
SQL];
$steps[] = ['Add the transfers of wrong entries', (int) $one("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'fund_transfers'") === 0, <<<'SQL'
CREATE TABLE `fund_transfers` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `txn_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL,
  `source_type` ENUM('gf','loan','fee') NOT NULL,
  `source_id` BIGINT UNSIGNED NOT NULL,
  `source_reference` VARCHAR(40) NOT NULL,
  `source_date` DATE NOT NULL,
  `from_customer_id` BIGINT UNSIGNED NOT NULL,
  `target_type` ENUM('gf','loan','fee') NOT NULL,
  `target_reference` VARCHAR(40) NOT NULL,
  `to_customer_id` BIGINT UNSIGNED NOT NULL,
  `taken_reference` VARCHAR(40) NOT NULL,
  `rest_reference` VARCHAR(40) NULL DEFAULT NULL,
  `entered_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `reason` VARCHAR(300) NOT NULL,
  `created_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_fund_transfers_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_fund_transfers_reference` (`tenant_id`,`reference`),
  KEY `ix_fund_transfers_source` (`tenant_id`,`source_type`,`source_id`),
  KEY `ix_fund_transfers_txn_date` (`tenant_id`,`txn_date`),
  CONSTRAINT `fk_fund_transfers_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fund_transfers_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fund_transfers_from_customer_id` FOREIGN KEY (`tenant_id`,`from_customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fund_transfers_to_customer_id` FOREIGN KEY (`tenant_id`,`to_customer_id`) REFERENCES `customers` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fund_transfers_entered_by` FOREIGN KEY (`tenant_id`,`entered_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_fund_transfers_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_fund_transfers_amount` CHECK (amount > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Money of a wrong entry moved to the right account after the day was closed, by the General Manager'
SQL];
$steps[] = ['Protect the transfers, part 1', (int) $one("SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE() AND trigger_name = 'trg_fund_transfers_bu'") === 0, <<<'SQL'
CREATE TRIGGER trg_fund_transfers_bu BEFORE UPDATE ON `fund_transfers` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transfer of funds cannot be changed or deleted';
END
SQL];
$steps[] = ['Protect the transfers, part 2', (int) $one("SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE() AND trigger_name = 'trg_fund_transfers_bd'") === 0, <<<'SQL'
CREATE TRIGGER trg_fund_transfers_bd BEFORE DELETE ON `fund_transfers` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a transfer of funds cannot be changed or deleted';
END
SQL];
$steps[] = ['Add the fee to what officers hand in', !$column('cashier_bankings', 'fee_amount'), <<<'SQL'
ALTER TABLE `cashier_bankings` ADD COLUMN `fee_amount` DECIMAL(19,4) NOT NULL DEFAULT 0 AFTER `loan_amount`, DROP CONSTRAINT `ck_cashier_bankings_parts`, ADD CONSTRAINT `ck_cashier_bankings_parts` CHECK (gf_amount IS NULL OR (gf_amount >= 0 AND loan_amount >= 0 AND fee_amount >= 0 AND amount = gf_amount + loan_amount + fee_amount))
SQL];
$steps[] = ['Protect the fee too, part 1', $new, 'DROP TRIGGER IF EXISTS trg_cashier_bankings_bu'];
$steps[] = ['Protect the fee too, part 2', $new, <<<'SQL'
CREATE TRIGGER trg_cashier_bankings_bu BEFORE UPDATE ON `cashier_bankings` FOR EACH ROW
BEGIN
  IF OLD.status <> 'waiting' OR NEW.status NOT IN ('received','refused','cancelled') OR NOT (OLD.`id` <=> NEW.`id`
      AND OLD.`tenant_id` <=> NEW.`tenant_id`
      AND OLD.`branch_id` <=> NEW.`branch_id`
      AND OLD.`user_id` <=> NEW.`user_id`
      AND OLD.`business_date` <=> NEW.`business_date`
      AND OLD.`currency` <=> NEW.`currency`
      AND OLD.`amount` <=> NEW.`amount`
      AND OLD.`gf_amount` <=> NEW.`gf_amount`
      AND OLD.`loan_amount` <=> NEW.`loan_amount`
      AND OLD.`fee_amount` <=> NEW.`fee_amount`
      AND OLD.`shortage` <=> NEW.`shortage`
      AND OLD.`bank_reference` <=> NEW.`bank_reference`
      AND OLD.`note` <=> NEW.`note`
      AND OLD.`created_by` <=> NEW.`created_by`
      AND OLD.`created_at` <=> NEW.`created_at`
      AND OLD.`reference` <=> NEW.`reference`
      AND OLD.`cash_account_id` <=> NEW.`cash_account_id`
      AND OLD.`bank_account_id` <=> NEW.`bank_account_id`
      AND OLD.`slip_path` <=> NEW.`slip_path`) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a bank deposit can only be received, refused or cancelled once';
  END IF;
  IF NEW.status = 'received' AND NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a received bank deposit needs a posted journal';
  END IF;
END
SQL];
$steps[] = ['Add the transfer account to the starter chart', $one("SELECT id FROM gl_account_templates WHERE code = '1350'") === false, <<<'SQL'
INSERT INTO gl_account_templates (code, name, account_type, normal_side, parent_code, is_header, is_control, cash_flow_category) VALUES ('1350','Transfers between accounts','asset','debit','1300',0,1,'operating')
SQL];
$steps[] = ['Add the posting key of transfers', $one("SELECT id FROM gl_mapping_keys WHERE mapping_key = 'transfer.clearing'") === false, <<<'SQL'
INSERT INTO gl_mapping_keys (mapping_key, description, expected_type, default_template_id) SELECT 'transfer.clearing', 'Transfers between accounts', 'asset', id FROM gl_account_templates WHERE code = '1350'
SQL];
$steps[] = ['Add the transfer account to each institution', $new, <<<'SQL'
INSERT INTO gl_accounts (tenant_id, code, name, account_type, normal_side, parent_id, is_header, is_control, cash_flow_category) SELECT t.id, IF(EXISTS (SELECT 1 FROM gl_accounts x WHERE x.tenant_id = t.id AND x.code = '1350'), '1350-TR', '1350'), 'Transfers between accounts', 'asset', 'debit', (SELECT p.id FROM gl_accounts p WHERE p.tenant_id = t.id AND p.code = '1300' AND p.is_header = 1), 0, 1, 'operating' FROM tenants t WHERE NOT EXISTS (SELECT 1 FROM gl_accounts x WHERE x.tenant_id = t.id AND x.name = 'Transfers between accounts')
SQL];
$steps[] = ['Send transfers to that account', $new, <<<'SQL'
INSERT INTO gl_mappings (tenant_id, mapping_key_id, gl_account_id, effective_from) SELECT a.tenant_id, k.id, a.id, LEAST(s.business_date, COALESCE((SELECT MIN(f.start_date) FROM financial_periods f WHERE f.tenant_id = a.tenant_id), s.business_date)) FROM gl_accounts a JOIN tenant_settings s ON s.tenant_id = a.tenant_id JOIN gl_mapping_keys k ON k.mapping_key = 'transfer.clearing' WHERE a.name = 'Transfers between accounts' AND NOT EXISTS (SELECT 1 FROM gl_mappings m WHERE m.tenant_id = a.tenant_id AND m.mapping_key_id = k.id)
SQL];
$steps[] = ['Add the permission to transfer the money of a wrong entry', $one("SELECT id FROM permissions WHERE code = 'fund_transfers.create'") === false, <<<'SQL'
INSERT INTO permissions (code, module, action, scope, description) VALUES ('fund_transfers.create','fund_transfers','create','tenant','Move the money of a wrong entry to the right account after the day was closed')
SQL];
$steps[] = ['Give it to the General Manager in new institutions', $new, <<<'SQL'
INSERT IGNORE INTO role_template_permissions (role_template_id, permission_id) SELECT r.id, p.id FROM role_templates r JOIN permissions p ON p.code = 'fund_transfers.create' WHERE r.code = 'general_manager'
SQL];
$steps[] = ['Give it to the General Manager role of each institution', $new, <<<'SQL'
INSERT IGNORE INTO role_permissions (tenant_id, role_id, permission_id) SELECT r.tenant_id, r.id, p.id FROM roles r JOIN permissions p ON p.code = 'fund_transfers.create' WHERE r.code = 'general_manager'
SQL];
$steps[] = ['Institutions with the three roles: the processing fee is paid before the application, and no longer taken from the loan', $new, <<<'SQL'
UPDATE fee_definitions f SET f.collection = 'before_application' WHERE f.event_code = 'loan_fee' AND f.loan_product_id IS NOT NULL AND f.collection IN ('deduct_at_disbursement','upfront') AND EXISTS (SELECT 1 FROM roles r WHERE r.tenant_id = f.tenant_id AND r.is_active = 1) AND NOT EXISTS (SELECT 1 FROM roles r JOIN role_permissions x ON x.tenant_id = r.tenant_id AND x.role_id = r.id JOIN permissions p ON p.id = x.permission_id AND p.code IN ('savings_products.view','savings_accounts.create','savings_transactions.transfer','susu_accounts.view','fixed_deposits.view') WHERE r.tenant_id = f.tenant_id AND r.is_active = 1)
SQL];
$steps[] = ['Record schema version 1.4.0', $new, "INSERT INTO schema_versions (version, description) VALUES ('1.4.0', 'Loans to groups with a loan for each member; fee paid before a loan is applied for; transfer of wrong entries by the General Manager')"];

// Version 1.5.0: one SMS connection for the whole platform, and the sender name of each institution.
$new = !$has('1.5.0');
$steps[] = ['Add the SMS name of institutions', (int) $one("SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'tenant_settings' AND column_name = 'sms_sender'") === 0, "ALTER TABLE tenant_settings ADD COLUMN `sms_sender` VARCHAR(11) NULL DEFAULT NULL COMMENT 'Name shown on SMS; empty: made from the name of the institution' AFTER `receipt_footer`"];
$steps[] = ['Switch off the SMS and email connections that institutions made themselves', $new, "UPDATE tenant_integrations i JOIN payment_providers p ON p.id = i.provider_id SET i.is_active = 0 WHERE p.category IN ('sms','email') AND i.is_active = 1"];
$pairs = "SELECT 'reports_customers.export' AS a, 'customers.view' AS b, 'customers.export' AS c UNION ALL SELECT 'reports_savings.export', 'savings_accounts.view', 'savings_accounts.export' UNION ALL SELECT 'reports_savings.export', 'savings_transactions.view', 'savings_transactions.export' UNION ALL SELECT 'reports_loans.export', 'loan_applications.view', 'loan_applications.export' UNION ALL SELECT 'reports_loans.export', 'loans.view', 'loans.export'";
$steps[] = ['Let roles that may download the financial reports also download the lists of customers, accounts and loans', $new, "INSERT INTO role_permissions (tenant_id, role_id, permission_id) SELECT r.tenant_id, r.id, pc.id FROM roles r JOIN ($pairs) z JOIN permissions pc ON pc.code = z.c WHERE EXISTS (SELECT 1 FROM role_permissions x JOIN permissions p ON p.id = x.permission_id WHERE x.tenant_id = r.tenant_id AND x.role_id = r.id AND p.code = 'reports_financial.export') AND EXISTS (SELECT 1 FROM role_permissions x JOIN permissions p ON p.id = x.permission_id WHERE x.tenant_id = r.tenant_id AND x.role_id = r.id AND p.code = z.a) AND EXISTS (SELECT 1 FROM role_permissions x JOIN permissions p ON p.id = x.permission_id WHERE x.tenant_id = r.tenant_id AND x.role_id = r.id AND p.code = z.b) AND NOT EXISTS (SELECT 1 FROM role_permissions x WHERE x.tenant_id = r.tenant_id AND x.role_id = r.id AND x.permission_id = pc.id)"];
$steps[] = ['Give the starting role Accountant the same downloads', $new, "INSERT INTO role_template_permissions (role_template_id, permission_id) SELECT t.id, p.id FROM role_templates t JOIN permissions p ON p.code IN ('customers.export','savings_accounts.export','savings_transactions.export','loan_applications.export','loans.export') WHERE t.code = 'accountant' AND NOT EXISTS (SELECT 1 FROM role_template_permissions x WHERE x.role_template_id = t.id AND x.permission_id = p.id)"];
$steps[] = ['Record schema version 1.5.0', $new, "INSERT INTO schema_versions (version, description) VALUES ('1.5.0', 'SMS set up once by the Super Admin, sent under the name of each institution')"];

// Version 1.6.0: treasury. Cash moves only after a second person approved it, and in the books only after it was sent and received.
// Transfers between branches that were already approved stay approved and still have to be sent. Other cash that was on its way had no approval; it never left the books, so it is asked for again.
$new = !$has('1.6.0');
$steps[] = ['Take off the old rules of cash transfers', $new, 'DROP TRIGGER IF EXISTS trg_cash_transfers_bi'];
$steps[] = ['Take off the old rules of changes to cash transfers', $new, 'DROP TRIGGER IF EXISTS trg_cash_transfers_bu'];
$steps[] = ['Let a bank account belong to one branch', !$column('bank_accounts', 'branch_id'), <<<'SQL'
ALTER TABLE `bank_accounts` ADD COLUMN `branch_id` BIGINT UNSIGNED NULL DEFAULT NULL AFTER `branch_name`, ADD CONSTRAINT `fk_bank_accounts_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
SQL];
$steps[] = ['Let a cash transfer have a bank account, its proof and its steps', !$column('cash_transfers', 'from_bank_account_id'), <<<'SQL'
ALTER TABLE `cash_transfers` DROP CONSTRAINT `ck_cash_transfers_accounts`, MODIFY `status` ENUM('initiated','pending_approval','approved','processing','posted','failed','reversed','cancelled','dispatched','rejected') NOT NULL DEFAULT 'pending_approval', MODIFY `from_cash_account_id` BIGINT UNSIGNED NULL DEFAULT NULL, MODIFY `to_cash_account_id` BIGINT UNSIGNED NULL DEFAULT NULL, MODIFY `transfer_type` ENUM('vault_to_till','till_to_vault','till_to_till','branch_transfer','bank_deposit','bank_withdrawal','vault_to_vault') NOT NULL DEFAULT 'vault_to_till',
  ADD COLUMN `from_bank_account_id` BIGINT UNSIGNED NULL DEFAULT NULL AFTER `transfer_type`,
  ADD COLUMN `to_bank_account_id` BIGINT UNSIGNED NULL DEFAULT NULL AFTER `from_bank_account_id`,
  ADD COLUMN `purpose` VARCHAR(200) NULL DEFAULT NULL AFTER `to_bank_account_id`,
  ADD COLUMN `carrier` VARCHAR(120) NULL DEFAULT NULL AFTER `purpose`,
  ADD COLUMN `dispatched_by` BIGINT UNSIGNED NULL DEFAULT NULL AFTER `carrier`,
  ADD COLUMN `dispatched_at` DATETIME NULL DEFAULT NULL AFTER `dispatched_by`,
  ADD COLUMN `bank_reference` VARCHAR(80) NULL DEFAULT NULL AFTER `dispatched_at`,
  ADD COLUMN `bank_date` DATE NULL DEFAULT NULL AFTER `bank_reference`,
  ADD COLUMN `slip_path` VARCHAR(255) NULL DEFAULT NULL AFTER `bank_date`,
  ADD COLUMN `slip_name` VARCHAR(255) NULL DEFAULT NULL AFTER `slip_path`,
  ADD COLUMN `slip_sha256` CHAR(64) NULL DEFAULT NULL AFTER `slip_name`,
  ADD COLUMN `slip_by` BIGINT UNSIGNED NULL DEFAULT NULL AFTER `slip_sha256`,
  ADD COLUMN `closed_by` BIGINT UNSIGNED NULL DEFAULT NULL AFTER `slip_by`,
  ADD COLUMN `closed_at` DATETIME NULL DEFAULT NULL AFTER `closed_by`,
  ADD COLUMN `closed_reason` VARCHAR(500) NULL DEFAULT NULL AFTER `closed_at`,
  ADD KEY `ix_cash_transfers_from_status` (`tenant_id`,`from_cash_account_id`,`status`),
  ADD KEY `ix_cash_transfers_to_status` (`tenant_id`,`to_cash_account_id`,`status`),
  ADD KEY `ix_cash_transfers_from_bank` (`tenant_id`,`from_bank_account_id`,`status`),
  ADD CONSTRAINT `fk_cash_transfers_from_bank_account_id` FOREIGN KEY (`tenant_id`,`from_bank_account_id`) REFERENCES `bank_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  ADD CONSTRAINT `fk_cash_transfers_to_bank_account_id` FOREIGN KEY (`tenant_id`,`to_bank_account_id`) REFERENCES `bank_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  ADD CONSTRAINT `fk_cash_transfers_dispatched_by` FOREIGN KEY (`tenant_id`,`dispatched_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  ADD CONSTRAINT `fk_cash_transfers_slip_by` FOREIGN KEY (`tenant_id`,`slip_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  ADD CONSTRAINT `fk_cash_transfers_closed_by` FOREIGN KEY (`tenant_id`,`closed_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  ADD CONSTRAINT `ck_cash_transfers_accounts` CHECK ((from_cash_account_id IS NULL) <> (from_bank_account_id IS NULL) AND (to_cash_account_id IS NULL) <> (to_bank_account_id IS NULL) AND (from_cash_account_id IS NOT NULL OR to_cash_account_id IS NOT NULL) AND (from_cash_account_id IS NULL OR to_cash_account_id IS NULL OR from_cash_account_id <> to_cash_account_id))
SQL];
$steps[] = ['Add a second officer to vaults', !$column('cash_accounts', 'deputy_user_id'), <<<'SQL'
ALTER TABLE `cash_accounts` ADD COLUMN `deputy_user_id` BIGINT UNSIGNED NULL DEFAULT NULL AFTER `custodian_user_id`, ADD CONSTRAINT `fk_cash_accounts_deputy_user_id` FOREIGN KEY (`tenant_id`,`deputy_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
SQL];
$steps[] = ['Add the table cash_counts', !$column('cash_counts', 'id'), <<<'SQL'
CREATE TABLE `cash_counts` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `cash_account_id` BIGINT UNSIGNED NOT NULL,
  `teller_session_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `business_date` DATE NOT NULL,
  `currency` CHAR(3) NOT NULL,
  `opening` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `received` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `paid` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `on_the_way` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `expected` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `counted` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `difference` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `note` VARCHAR(500) NULL DEFAULT NULL,
  `counted_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_cash_counts_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_cash_counts_reference` (`tenant_id`,`reference`),
  KEY `ix_cash_counts_account_date` (`tenant_id`,`cash_account_id`,`business_date`),
  CONSTRAINT `fk_cash_counts_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_counts_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_counts_cash_account_id` FOREIGN KEY (`tenant_id`,`cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_counts_teller_session_id` FOREIGN KEY (`tenant_id`,`teller_session_id`) REFERENCES `teller_sessions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_counts_counted_by` FOREIGN KEY (`tenant_id`,`counted_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_cash_counts_expected` CHECK (expected = opening + received - paid - on_the_way),
  CONSTRAINT `ck_cash_counts_difference` CHECK (difference = counted - expected)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Counts of vaults and tills during the day'
SQL];
$steps[] = ['Add the table cash_count_lines', !$column('cash_count_lines', 'id'), <<<'SQL'
CREATE TABLE `cash_count_lines` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `cash_count_id` BIGINT UNSIGNED NOT NULL,
  `denomination` DECIMAL(19,4) NOT NULL,
  `quantity` INT UNSIGNED NOT NULL,
  `line_total` DECIMAL(19,4) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_cash_count_lines_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_cash_count_lines_note` (`tenant_id`,`cash_count_id`,`denomination`),
  CONSTRAINT `fk_cash_count_lines_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_count_lines_cash_count_id` FOREIGN KEY (`tenant_id`,`cash_count_id`) REFERENCES `cash_counts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_cash_count_lines_total` CHECK (line_total = denomination * quantity)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Notes and coins of a count'
SQL];
$steps[] = ['Add the table cash_cases', !$column('cash_cases', 'id'), <<<'SQL'
CREATE TABLE `cash_cases` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `reference` VARCHAR(40) NOT NULL,
  `cash_account_id` BIGINT UNSIGNED NOT NULL,
  `teller_session_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `cash_count_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `journal_entry_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `business_date` DATE NOT NULL,
  `kind` ENUM('shortage','overage') NOT NULL,
  `amount` DECIMAL(19,4) NOT NULL,
  `staff_user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `status` ENUM('open','proposed','resolved') NOT NULL DEFAULT 'open',
  `proposal` ENUM('written_off','recovered','found','kept','returned','entry') NULL DEFAULT NULL,
  `proposed_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `proposed_at` DATETIME NULL DEFAULT NULL,
  `decided_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `decided_at` DATETIME NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_cash_cases_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_cash_cases_reference` (`tenant_id`,`reference`),
  UNIQUE KEY `uq_cash_cases_cash_count_id` (`tenant_id`,`cash_count_id`),
  UNIQUE KEY `uq_cash_cases_journal_entry_id` (`tenant_id`,`journal_entry_id`),
  KEY `ix_cash_cases_status` (`tenant_id`,`status`,`cash_account_id`),
  CONSTRAINT `fk_cash_cases_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_cash_account_id` FOREIGN KEY (`tenant_id`,`cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_teller_session_id` FOREIGN KEY (`tenant_id`,`teller_session_id`) REFERENCES `teller_sessions` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_cash_count_id` FOREIGN KEY (`tenant_id`,`cash_count_id`) REFERENCES `cash_counts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_journal_entry_id` FOREIGN KEY (`tenant_id`,`journal_entry_id`) REFERENCES `journal_entries` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_staff_user_id` FOREIGN KEY (`tenant_id`,`staff_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_proposed_by` FOREIGN KEY (`tenant_id`,`proposed_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_decided_by` FOREIGN KEY (`tenant_id`,`decided_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_cases_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_cash_cases_amount` CHECK (amount > 0),
  CONSTRAINT `ck_cash_cases_decided` CHECK (status <> 'resolved' OR (decided_by IS NOT NULL AND proposal IS NOT NULL))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Cash shortages and overages under investigation'
SQL];
$steps[] = ['Add the table cash_case_notes', !$column('cash_case_notes', 'id'), <<<'SQL'
CREATE TABLE `cash_case_notes` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `cash_case_id` BIGINT UNSIGNED NOT NULL,
  `kind` ENUM('explanation','note','finding','proposal','sent_back','decision','adjustment') NOT NULL,
  `body` VARCHAR(1000) NOT NULL,
  `file_path` VARCHAR(255) NULL DEFAULT NULL,
  `file_name` VARCHAR(255) NULL DEFAULT NULL,
  `file_sha256` CHAR(64) NULL DEFAULT NULL,
  `created_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_cash_case_notes_tenant_row` (`tenant_id`,`id`),
  KEY `ix_cash_case_notes_case` (`tenant_id`,`cash_case_id`,`id`),
  CONSTRAINT `fk_cash_case_notes_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_case_notes_cash_case_id` FOREIGN KEY (`tenant_id`,`cash_case_id`) REFERENCES `cash_cases` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_cash_case_notes_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='What was said, found and decided about a cash difference'
SQL];
$steps[] = ['Keep what was written about earlier transfers as their purpose', $new, <<<'SQL'
UPDATE cash_transfers SET purpose = LEFT(notes, 200) WHERE purpose IS NULL AND notes IS NOT NULL
SQL];
$steps[] = ['Approved transfers between branches wait to be sent', $new, <<<'SQL'
UPDATE cash_transfers SET status = 'approved' WHERE status IN ('initiated','processing') AND approved_by IS NOT NULL AND NOT (approved_by <=> created_by)
SQL];
$steps[] = ['Transfers that nobody approved are cancelled; the cash stays with its sender', $new, <<<'SQL'
UPDATE cash_transfers SET status = 'cancelled', closed_at = UTC_TIMESTAMP(), closed_reason = 'Cancelled by the upgrade: transfers now need approval. Ask again.' WHERE status IN ('initiated','processing','pending_approval')
SQL];
$steps[] = ['Requests for vault cash and branch transfers that still wait are cancelled; they are asked for again under Treasury', $new, <<<'SQL'
UPDATE approval_requests SET status = 'cancelled' WHERE status = 'pending' AND (action_code IN ('cash.branch_transfer','cash.vault_out') OR (action_code = 'cash.vault_in' AND payload NOT LIKE '%opening%'))
SQL];
$steps[] = ['Remove trg_cash_counts_bu if it is there', $new, <<<'SQL'
DROP TRIGGER IF EXISTS trg_cash_counts_bu
SQL];
$steps[] = ['Remove trg_cash_counts_bd if it is there', $new, <<<'SQL'
DROP TRIGGER IF EXISTS trg_cash_counts_bd
SQL];
$steps[] = ['Remove trg_cash_count_lines_bu if it is there', $new, <<<'SQL'
DROP TRIGGER IF EXISTS trg_cash_count_lines_bu
SQL];
$steps[] = ['Remove trg_cash_count_lines_bd if it is there', $new, <<<'SQL'
DROP TRIGGER IF EXISTS trg_cash_count_lines_bd
SQL];
$steps[] = ['Remove trg_cash_case_notes_bu if it is there', $new, <<<'SQL'
DROP TRIGGER IF EXISTS trg_cash_case_notes_bu
SQL];
$steps[] = ['Remove trg_cash_case_notes_bd if it is there', $new, <<<'SQL'
DROP TRIGGER IF EXISTS trg_cash_case_notes_bd
SQL];
$steps[] = ['Remove trg_cash_cases_bu if it is there', $new, <<<'SQL'
DROP TRIGGER IF EXISTS trg_cash_cases_bu
SQL];
$steps[] = ['Remove trg_cash_cases_bd if it is there', $new, <<<'SQL'
DROP TRIGGER IF EXISTS trg_cash_cases_bd
SQL];
$steps[] = ['Open an investigation for each cash difference that is still in the books', $new, <<<'SQL'
INSERT INTO cash_cases (tenant_id, branch_id, reference, cash_account_id, teller_session_id, journal_entry_id, business_date, kind, amount, staff_user_id, created_by, created_at) SELECT z.tenant_id, z.branch_id, CONCAT('DC-', LPAD(ROW_NUMBER() OVER (PARTITION BY z.tenant_id ORDER BY z.created_at, z.journal_entry_id), 6, '0')), z.cash_account_id, z.teller_session_id, z.journal_entry_id, z.business_date, z.kind, z.amount, z.staff, z.by_id, z.created_at FROM (
  SELECT x.tenant_id, s.branch_id, l.cash_account_id, s.id AS teller_session_id, x.journal_entry_id, s.business_date, x.exception_type AS kind, x.amount, l.user_id AS staff, x.authorised_by AS by_id, x.created_at FROM teller_exceptions x JOIN teller_sessions s ON s.tenant_id = x.tenant_id AND s.id = x.teller_session_id JOIN tellers l ON l.tenant_id = s.tenant_id AND l.id = s.teller_id
  UNION ALL SELECT h.tenant_id, h.branch_id, h.cash_account_id, (SELECT MIN(j.subledger_id) FROM journal_lines j WHERE j.tenant_id = h.tenant_id AND j.journal_entry_id = h.journal_entry_id AND j.subledger_type = 'teller_session'), h.journal_entry_id, h.business_date, 'shortage', h.shortage, h.user_id, h.decided_by, h.decided_at FROM cashier_bankings h WHERE h.shortage > 0 AND h.status = 'received'
) z WHERE z.journal_entry_id IS NOT NULL AND (SELECT COALESCE(SUM(j.debit - j.credit), 0) FROM journal_lines j JOIN journal_entries e ON e.tenant_id = j.tenant_id AND e.id = j.journal_entry_id AND e.status = 'posted' WHERE j.tenant_id = z.tenant_id AND j.subledger_type = 'teller_session' AND j.subledger_id = z.teller_session_id) <> 0
SQL];
$steps[] = ['Keep the reasons that were written at the time', $new, <<<'SQL'
INSERT INTO cash_case_notes (tenant_id, cash_case_id, kind, body, created_by, created_at) SELECT c.tenant_id, c.id, 'note', COALESCE((SELECT x.explanation FROM teller_exceptions x WHERE x.tenant_id = c.tenant_id AND x.journal_entry_id = c.journal_entry_id LIMIT 1), (SELECT h.decision_note FROM cashier_bankings h WHERE h.tenant_id = c.tenant_id AND h.journal_entry_id = c.journal_entry_id LIMIT 1), 'Recorded before investigations were kept'), c.created_by, c.created_at FROM cash_cases c
SQL];
$steps[] = ['Number the next investigations after them', $new, <<<'SQL'
INSERT IGNORE INTO number_sequences (tenant_id, sequence_key, prefix, pad_length, next_value) SELECT tenant_id, 'cash_case', 'DC-', 6, COUNT(*) + 1 FROM cash_cases GROUP BY tenant_id
SQL];
$steps[] = ['Protect the records: trg_cash_transfers_bi', $new, <<<'SQL'
CREATE TRIGGER trg_cash_transfers_bi BEFORE INSERT ON `cash_transfers` FOR EACH ROW
BEGIN
  IF NEW.status NOT IN ('pending_approval','posted') OR (NEW.status = 'posted' AND NEW.reversal_of_id IS NULL) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a cash transfer starts as a request';
  END IF;
  IF NEW.status = 'posted' THEN
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM `cash_transfers` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
    END IF;
    SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
  END IF;
END
SQL];
$steps[] = ['Protect the records: trg_cash_transfers_bu', $new, <<<'SQL'
CREATE TRIGGER trg_cash_transfers_bu BEFORE UPDATE ON `cash_transfers` FOR EACH ROW
BEGIN
  IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`created_at` <=> NEW.`created_at`
        AND OLD.`from_cash_account_id` <=> NEW.`from_cash_account_id`
        AND OLD.`to_cash_account_id` <=> NEW.`to_cash_account_id`
        AND OLD.`from_bank_account_id` <=> NEW.`from_bank_account_id`
        AND OLD.`to_bank_account_id` <=> NEW.`to_bank_account_id`
        AND OLD.`transfer_type` <=> NEW.`transfer_type`
        AND CAST(OLD.`purpose` AS BINARY) <=> CAST(NEW.`purpose` AS BINARY)
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: the amount, places and purpose of a cash transfer cannot be changed';
  END IF;
  IF OLD.status IN ('posted','reversed','cancelled','rejected','failed') THEN
    IF NOT (OLD.`txn_date` <=> NEW.`txn_date`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND OLD.`teller_session_id` <=> NEW.`teller_session_id`
        AND OLD.`received_by` <=> NEW.`received_by`
        AND OLD.`received_at` <=> NEW.`received_at`
        AND CAST(OLD.`carrier` AS BINARY) <=> CAST(NEW.`carrier` AS BINARY)
        AND OLD.`dispatched_by` <=> NEW.`dispatched_by`
        AND OLD.`dispatched_at` <=> NEW.`dispatched_at`
        AND CAST(OLD.`bank_reference` AS BINARY) <=> CAST(NEW.`bank_reference` AS BINARY)
        AND OLD.`bank_date` <=> NEW.`bank_date`
        AND CAST(OLD.`slip_path` AS BINARY) <=> CAST(NEW.`slip_path` AS BINARY)
        AND CAST(OLD.`slip_name` AS BINARY) <=> CAST(NEW.`slip_name` AS BINARY)
        AND CAST(OLD.`slip_sha256` AS BINARY) <=> CAST(NEW.`slip_sha256` AS BINARY)
        AND OLD.`slip_by` <=> NEW.`slip_by`
        AND OLD.`closed_by` <=> NEW.`closed_by`
        AND OLD.`closed_at` <=> NEW.`closed_at`
        AND CAST(OLD.`closed_reason` AS BINARY) <=> CAST(NEW.`closed_reason` AS BINARY)) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: finished cash transfers cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `cash_transfers` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSEIF NEW.status <> OLD.status THEN
    IF NOT ((OLD.status = 'pending_approval' AND NEW.status IN ('approved','rejected','cancelled'))
        OR (OLD.status = 'approved' AND NEW.status IN ('dispatched','cancelled'))
        OR (OLD.status = 'dispatched' AND NEW.status IN ('posted','cancelled'))) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a cash transfer cannot skip a step';
    END IF;
    IF NEW.status = 'approved' AND (NEW.approved_by IS NULL OR NEW.approved_by <=> NEW.created_by) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: someone else must approve a cash transfer';
    END IF;
    IF NEW.status = 'dispatched' AND (NEW.dispatched_by IS NULL OR NEW.dispatched_at IS NULL) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: say who sent the cash';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.received_by IS NULL OR NEW.received_by <=> NEW.dispatched_by OR NEW.received_by <=> NEW.slip_by THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: someone else must receive the cash';
      END IF;
      IF NEW.transfer_type IN ('bank_deposit','bank_withdrawal') AND (NEW.bank_reference IS NULL OR NEW.bank_date IS NULL OR NEW.slip_path IS NULL) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a bank movement needs its bank slip';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END
SQL];
$steps[] = ['Protect the records: trg_cash_counts_bu', $new, <<<'SQL'
CREATE TRIGGER trg_cash_counts_bu BEFORE UPDATE ON `cash_counts` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash_counts is append-only';
END
SQL];
$steps[] = ['Protect the records: trg_cash_counts_bd', $new, <<<'SQL'
CREATE TRIGGER trg_cash_counts_bd BEFORE DELETE ON `cash_counts` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash_counts is append-only';
END
SQL];
$steps[] = ['Protect the records: trg_cash_count_lines_bu', $new, <<<'SQL'
CREATE TRIGGER trg_cash_count_lines_bu BEFORE UPDATE ON `cash_count_lines` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash_count_lines is append-only';
END
SQL];
$steps[] = ['Protect the records: trg_cash_count_lines_bd', $new, <<<'SQL'
CREATE TRIGGER trg_cash_count_lines_bd BEFORE DELETE ON `cash_count_lines` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash_count_lines is append-only';
END
SQL];
$steps[] = ['Protect the records: trg_cash_case_notes_bu', $new, <<<'SQL'
CREATE TRIGGER trg_cash_case_notes_bu BEFORE UPDATE ON `cash_case_notes` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash_case_notes is append-only';
END
SQL];
$steps[] = ['Protect the records: trg_cash_case_notes_bd', $new, <<<'SQL'
CREATE TRIGGER trg_cash_case_notes_bd BEFORE DELETE ON `cash_case_notes` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash_case_notes is append-only';
END
SQL];
$steps[] = ['Protect the records: trg_cash_cases_bu', $new, <<<'SQL'
CREATE TRIGGER trg_cash_cases_bu BEFORE UPDATE ON `cash_cases` FOR EACH ROW
BEGIN
  IF OLD.status = 'resolved' OR NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`cash_account_id` <=> NEW.`cash_account_id`
        AND OLD.`teller_session_id` <=> NEW.`teller_session_id`
        AND OLD.`cash_count_id` <=> NEW.`cash_count_id`
        AND OLD.`business_date` <=> NEW.`business_date`
        AND OLD.`kind` <=> NEW.`kind`
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`staff_user_id` <=> NEW.`staff_user_id`
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`created_at` <=> NEW.`created_at`
        AND (OLD.journal_entry_id IS NULL OR OLD.journal_entry_id <=> NEW.journal_entry_id)) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: what was found in a cash difference cannot be changed';
  END IF;
  IF NEW.status = 'resolved' AND (OLD.status <> 'proposed' OR NEW.decided_by <=> OLD.proposed_by OR NEW.decided_by <=> OLD.staff_user_id) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: someone else must decide a cash difference';
  END IF;
END
SQL];
$steps[] = ['Protect the records: trg_cash_cases_bd', $new, <<<'SQL'
CREATE TRIGGER trg_cash_cases_bd BEFORE DELETE ON `cash_cases` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: cash differences cannot be deleted';
END
SQL];
$steps[] = ['Record schema version 1.6.0', $new, "INSERT INTO schema_versions (version, description) VALUES ('1.6.0', 'Treasury: cash transfers with approval, sending and receipt, bank slips, counts of vaults and tills, and investigation of cash differences')"];

// Version 1.7.0: the record of loans paid out. Older payouts get what the books already say about them; who received the money stays empty there.
$new = !$has('1.7.0');
$steps[] = ['Take off the old rules of changes to loans paid out', $new, 'DROP TRIGGER IF EXISTS trg_loan_disbursements_bu'];
$steps[] = ['Let a loan payout keep its source, officer and receiver', !$column('loan_disbursements', 'cash_account_id'), <<<'SQL'
ALTER TABLE `loan_disbursements`
  ADD COLUMN `cash_account_id` BIGINT UNSIGNED NULL DEFAULT NULL AFTER `teller_session_id`,
  ADD COLUMN `bank_account_id` BIGINT UNSIGNED NULL DEFAULT NULL AFTER `cash_account_id`,
  ADD COLUMN `bank_reference` VARCHAR(100) NULL DEFAULT NULL AFTER `bank_account_id`,
  ADD COLUMN `officer_user_id` BIGINT UNSIGNED NULL DEFAULT NULL AFTER `bank_reference`,
  ADD COLUMN `received_by` VARCHAR(150) NULL DEFAULT NULL AFTER `officer_user_id`,
  ADD COLUMN `received_id` VARCHAR(100) NULL DEFAULT NULL AFTER `received_by`,
  ADD CONSTRAINT `fk_loan_disbursements_cash_account_id` FOREIGN KEY (`tenant_id`,`cash_account_id`) REFERENCES `cash_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  ADD CONSTRAINT `fk_loan_disbursements_bank_account_id` FOREIGN KEY (`tenant_id`,`bank_account_id`) REFERENCES `bank_accounts` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  ADD CONSTRAINT `fk_loan_disbursements_officer_user_id` FOREIGN KEY (`tenant_id`,`officer_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT
SQL];
$steps[] = ['Fill in the till, vault and officer of older payouts', $new, "UPDATE loan_disbursements d JOIN loans l ON l.tenant_id = d.tenant_id AND l.id = d.loan_id LEFT JOIN cash_transactions c ON c.tenant_id = d.tenant_id AND c.source_type = 'loan' AND c.source_reference = d.reference SET d.officer_user_id = l.officer_user_id, d.cash_account_id = c.cash_account_id, d.bank_reference = IF(d.method = 'bank' AND d.reversal_of_id IS NULL, LEFT(d.notes, 100), NULL), d.updated_at = d.updated_at"];
$steps[] = ['Fill in the bank account of older payouts', $new, "UPDATE loan_disbursements d JOIN (SELECT x.tenant_id, x.journal_entry_id, MIN(b.id) AS bank FROM journal_lines x JOIN bank_accounts b ON b.tenant_id = x.tenant_id AND b.gl_account_id = x.gl_account_id GROUP BY x.tenant_id, x.journal_entry_id HAVING COUNT(DISTINCT b.id) = 1) z ON z.tenant_id = d.tenant_id AND z.journal_entry_id = d.journal_entry_id SET d.bank_account_id = z.bank, d.updated_at = d.updated_at WHERE d.method = 'bank'"];
$steps[] = ['Protect the records: trg_loan_disbursements_bu', $new, <<<'SQL'
CREATE TRIGGER trg_loan_disbursements_bu BEFORE UPDATE ON `loan_disbursements` FOR EACH ROW
BEGIN
  IF OLD.status IN ('posted','reversed') THEN
    IF NOT (OLD.`id` <=> NEW.`id`
        AND OLD.`tenant_id` <=> NEW.`tenant_id`
        AND OLD.`branch_id` <=> NEW.`branch_id`
        AND CAST(OLD.`reference` AS BINARY) <=> CAST(NEW.`reference` AS BINARY)
        AND OLD.`txn_date` <=> NEW.`txn_date`
        AND CAST(OLD.`currency` AS BINARY) <=> CAST(NEW.`currency` AS BINARY)
        AND OLD.`amount` <=> NEW.`amount`
        AND OLD.`channel` <=> NEW.`channel`
        AND OLD.`journal_entry_id` <=> NEW.`journal_entry_id`
        AND OLD.`reversal_of_id` <=> NEW.`reversal_of_id`
        AND CAST(OLD.`reversal_reason` AS BINARY) <=> CAST(NEW.`reversal_reason` AS BINARY)
        AND OLD.`created_by` <=> NEW.`created_by`
        AND OLD.`approved_by` <=> NEW.`approved_by`
        AND OLD.`approved_at` <=> NEW.`approved_at`
        AND OLD.`posted_by` <=> NEW.`posted_by`
        AND OLD.`posted_at` <=> NEW.`posted_at`
        AND CAST(OLD.`notes` AS BINARY) <=> CAST(NEW.`notes` AS BINARY)
        AND OLD.`loan_id` <=> NEW.`loan_id`
        AND OLD.`method` <=> NEW.`method`
        AND OLD.`fees_deducted` <=> NEW.`fees_deducted`
        AND OLD.`net_amount` <=> NEW.`net_amount`
        AND OLD.`savings_account_id` <=> NEW.`savings_account_id`
        AND OLD.`teller_session_id` <=> NEW.`teller_session_id`
        AND OLD.`cash_account_id` <=> NEW.`cash_account_id`
        AND OLD.`bank_account_id` <=> NEW.`bank_account_id`
        AND CAST(OLD.`bank_reference` AS BINARY) <=> CAST(NEW.`bank_reference` AS BINARY)
        AND OLD.`officer_user_id` <=> NEW.`officer_user_id`
        AND CAST(OLD.`received_by` AS BINARY) <=> CAST(NEW.`received_by` AS BINARY)
        AND CAST(OLD.`received_id` AS BINARY) <=> CAST(NEW.`received_id` AS BINARY)
        AND OLD.`created_at` <=> NEW.`created_at`) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: posted transactions cannot be changed';
    END IF;
    IF NEW.status <> OLD.status AND NOT (OLD.status = 'posted' AND NEW.status = 'reversed'
        AND EXISTS (SELECT 1 FROM `loan_disbursements` WHERE tenant_id = OLD.tenant_id AND reversal_of_id = OLD.id AND status = 'posted')) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction can only change through a posted reversal';
    END IF;
  ELSE
    IF OLD.status IN ('failed','cancelled') OR NEW.status = 'reversed' THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: transaction status change is not allowed';
    END IF;
    IF NEW.status = 'posted' THEN
      IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id AND status = 'posted') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a posted transaction needs a posted journal';
      END IF;
      IF NEW.reversal_of_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `loan_disbursements` WHERE tenant_id = NEW.tenant_id AND id = NEW.reversal_of_id AND status = 'posted' AND reversal_of_id IS NULL AND amount = NEW.amount) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: reversal does not match an original posted transaction';
      END IF;
      SET NEW.posted_at = COALESCE(NEW.posted_at, UTC_TIMESTAMP());
    END IF;
  END IF;
END
SQL];
$steps[] = ['Let the General Manager pay out loans that somebody else approved', $new, "INSERT INTO role_permissions (tenant_id, role_id, permission_id) SELECT r.tenant_id, r.id, p.id FROM roles r JOIN permissions p ON p.code = 'loans.disburse' WHERE r.code = 'general_manager' AND NOT EXISTS (SELECT 1 FROM role_permissions x WHERE x.tenant_id = r.tenant_id AND x.role_id = r.id AND x.permission_id = p.id)"];
$steps[] = ['Give the starting role General Manager the same right', $new, "INSERT INTO role_template_permissions (role_template_id, permission_id) SELECT r.id, p.id FROM role_templates r JOIN permissions p ON p.code = 'loans.disburse' WHERE r.code = 'general_manager' AND NOT EXISTS (SELECT 1 FROM role_template_permissions x WHERE x.role_template_id = r.id AND x.permission_id = p.id)"];
$steps[] = ['Call the role Cashier Officer', $new, "UPDATE roles SET name = 'Officer' WHERE code = 'cashier' AND name = 'Cashier' AND NOT EXISTS (SELECT 1 FROM (SELECT tenant_id FROM roles WHERE name = 'Officer') z WHERE z.tenant_id = roles.tenant_id)"];
$steps[] = ['Call the starting role Cashier Officer', $new, "UPDATE role_templates SET name = 'Officer' WHERE code = 'cashier' AND name = 'Cashier'"];
$steps[] = ['Record schema version 1.7.0', $new, "INSERT INTO schema_versions (version, description) VALUES ('1.7.0', 'Loans paid out: place the money came from, bank reference, officer in charge and who received it; the role Cashier is called Officer')"];
// Version 1.7.1: the General Manager and the accountant take deposits as well, tills close with the day, and a reversal can bring cash back from the vault.
$new = !$has('1.7.1'); $wide = "SELECT tenant_id FROM (SELECT DISTINCT w.tenant_id FROM roles w JOIN role_permissions y ON y.tenant_id = w.tenant_id AND y.role_id = w.id JOIN permissions v ON v.id = y.permission_id AND v.code IN ('savings_products.view','savings_accounts.create','savings_transactions.transfer','susu_accounts.view','fixed_deposits.view') WHERE w.is_active = 1) full_menu"; // Institutions that use more than loans and the guaranteed fund keep their own roles as they are.
$steps[] = ['Let the record of confirmed cash also show cash that goes back for a reversal', $new, <<<'SQL'
ALTER TABLE `cashier_bankings` DROP CONSTRAINT `ck_cashier_bankings_parts`, DROP CONSTRAINT `ck_cashier_bankings_amount`, DROP CONSTRAINT `ck_cashier_bankings_shortage`,
  ADD CONSTRAINT `ck_cashier_bankings_parts` CHECK (gf_amount IS NULL OR (amount = gf_amount + loan_amount + fee_amount AND ((gf_amount >= 0 AND loan_amount >= 0 AND fee_amount >= 0) OR (gf_amount <= 0 AND loan_amount <= 0 AND fee_amount <= 0)))),
  ADD CONSTRAINT `ck_cashier_bankings_amount` CHECK (amount >= 0 OR shortage = 0),
  ADD CONSTRAINT `ck_cashier_bankings_shortage` CHECK (shortage >= 0 AND (shortage = 0 OR (shortage <= amount AND decision_note IS NOT NULL)))
SQL];
foreach (['general_manager' => ['savings_transactions.deposit', 'loans.repay'], 'accountant' => ['savings_transactions.deposit', 'loans.repay', 'savings_transactions.withdraw']] as $role => $codes) {
    $in = "'" . implode("','", $codes) . "'"; $who = $role === 'accountant' ? 'accountant' : 'General Manager';
    $steps[] = ["Let the $who take deposits and loan repayments", $new, "INSERT INTO role_permissions (tenant_id, role_id, permission_id) SELECT r.tenant_id, r.id, p.id FROM roles r JOIN permissions p ON p.code IN ($in) WHERE r.code = '$role' AND r.tenant_id NOT IN ($wide) AND NOT EXISTS (SELECT 1 FROM role_permissions x WHERE x.tenant_id = r.tenant_id AND x.role_id = r.id AND x.permission_id = p.id)"];
    $steps[] = ["Give the starting role of the $who the same rights", $new, "INSERT INTO role_template_permissions (role_template_id, permission_id) SELECT r.id, p.id FROM role_templates r JOIN permissions p ON p.code IN ($in) WHERE r.code = '$role' AND NOT EXISTS (SELECT 1 FROM role_template_permissions x WHERE x.role_template_id = r.id AND x.permission_id = p.id)"];
}
$steps[] = ['Officers no longer close their own till', $new, "DELETE x FROM role_permissions x JOIN roles r ON r.tenant_id = x.tenant_id AND r.id = x.role_id AND r.code = 'cashier' JOIN permissions p ON p.id = x.permission_id AND p.code = 'teller_sessions.close' WHERE r.tenant_id NOT IN ($wide)"];
$steps[] = ['The same for the starting role Officer', $new, "DELETE x FROM role_template_permissions x JOIN role_templates r ON r.id = x.role_template_id AND r.code = 'cashier' JOIN permissions p ON p.id = x.permission_id AND p.code = 'teller_sessions.close'"];
$steps[] = ['Record schema version 1.7.1', $new, "INSERT INTO schema_versions (version, description) VALUES ('1.7.1', 'The General Manager and the accountant take deposits too; tills close with the business day; a reversal can bring cash back from the vault')"];
// Version 1.7.2: only the General Manager pays guaranteed fund back to customers.
$new = !$has('1.7.2');
$steps[] = ['Let the General Manager pay guaranteed fund back to customers', $new, "INSERT INTO role_permissions (tenant_id, role_id, permission_id) SELECT r.tenant_id, r.id, p.id FROM roles r JOIN permissions p ON p.code = 'savings_transactions.withdraw' WHERE r.code = 'general_manager' AND r.tenant_id NOT IN ($wide) AND NOT EXISTS (SELECT 1 FROM role_permissions x WHERE x.tenant_id = r.tenant_id AND x.role_id = r.id AND x.permission_id = p.id)"];
$steps[] = ['Take that right from every other role', $new, "DELETE x FROM role_permissions x JOIN roles r ON r.tenant_id = x.tenant_id AND r.id = x.role_id AND r.code <> 'general_manager' JOIN permissions p ON p.id = x.permission_id AND p.code = 'savings_transactions.withdraw' WHERE r.tenant_id NOT IN ($wide)"];
$steps[] = ['The same for the starting role General Manager', $new, "INSERT INTO role_template_permissions (role_template_id, permission_id) SELECT r.id, p.id FROM role_templates r JOIN permissions p ON p.code = 'savings_transactions.withdraw' WHERE r.code = 'general_manager' AND NOT EXISTS (SELECT 1 FROM role_template_permissions x WHERE x.role_template_id = r.id AND x.permission_id = p.id)"];
$steps[] = ['The same for the other starting roles', $new, "DELETE x FROM role_template_permissions x JOIN role_templates r ON r.id = x.role_template_id AND r.code IN ('accountant', 'cashier') JOIN permissions p ON p.id = x.permission_id AND p.code = 'savings_transactions.withdraw'"];
$steps[] = ['Record schema version 1.7.2', $new, "INSERT INTO schema_versions (version, description) VALUES ('1.7.2', 'Only the General Manager pays guaranteed fund back to customers')"];
// Version 1.7.3: the contact form of the public page.
$steps[] = ['Add the messages from the contact form', !$column('contact_messages', 'id'), <<<'SQL'
CREATE TABLE `contact_messages` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `name` VARCHAR(120) NOT NULL,
  `institution` VARCHAR(150) NULL DEFAULT NULL,
  `email` VARCHAR(190) NULL DEFAULT NULL,
  `phone` VARCHAR(40) NULL DEFAULT NULL,
  `topic` VARCHAR(20) NOT NULL DEFAULT 'other',
  `message` TEXT NOT NULL,
  `ip_address` VARCHAR(45) NOT NULL,
  `status` ENUM('new','done') NOT NULL DEFAULT 'new',
  `handled_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `handled_at` DATETIME NULL DEFAULT NULL,
  `mail_status` ENUM('waiting','sending','sent','failed') NOT NULL DEFAULT 'waiting',
  `mail_attempts` INT UNSIGNED NOT NULL DEFAULT 0,
  `next_attempt_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `server_answer` VARCHAR(500) NULL DEFAULT NULL,
  `sent_to` VARCHAR(190) NULL DEFAULT NULL,
  `sent_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `ix_contact_messages_status_id` (`status`,`id`),
  KEY `ix_contact_messages_mail_status_next_attempt_at` (`mail_status`,`next_attempt_at`),
  KEY `ix_contact_messages_created_at` (`created_at`),
  KEY `ix_contact_messages_handled_by` (`handled_by`),
  CONSTRAINT `fk_contact_messages_handled_by` FOREIGN KEY (`handled_by`) REFERENCES `platform_admins` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_contact_messages_reach` CHECK (email IS NOT NULL OR phone IS NOT NULL)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Messages from the contact form of the public page'
SQL];
$steps[] = ['Record schema version 1.7.3', !$has('1.7.3'), "INSERT INTO schema_versions (version, description) VALUES ('1.7.3', 'Messages from the contact form of the public page')"];

// Version 1.7.4: a loan product may have no rate of its own; the rate is then entered on each application.
$steps[] = ['Let a loan product have no interest rate of its own', $one("SELECT is_nullable FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'loan_products' AND column_name = 'interest_rate'") !== 'YES', 'ALTER TABLE loan_products MODIFY interest_rate DECIMAL(9,6) NULL DEFAULT NULL'];
$steps[] = ['Add the interest rate to loan applications', !$column('loan_applications', 'interest_rate'), 'ALTER TABLE loan_applications ADD COLUMN interest_rate DECIMAL(9,6) NULL DEFAULT NULL AFTER last_repayment_on, ADD CONSTRAINT ck_loan_applications_rate CHECK (interest_rate >= 0)'];
$steps[] = ['Write the rate of each loan on its application', !$has('1.7.4'), 'UPDATE loan_applications a JOIN loans l ON l.tenant_id = a.tenant_id AND l.loan_application_id = a.id SET a.interest_rate = COALESCE((SELECT JSON_VALUE(r.old_terms, "$.rate") FROM loan_restructures r WHERE r.tenant_id = l.tenant_id AND r.loan_id = l.id AND r.status = "applied" ORDER BY r.id LIMIT 1), l.interest_rate) WHERE a.interest_rate IS NULL'];
$steps[] = ['Record schema version 1.7.4', !$has('1.7.4'), "INSERT INTO schema_versions (version, description) VALUES ('1.7.4', 'A loan product without a rate of its own: the interest rate is entered on each loan application')"];
// Version 1.7.5: no smallest and largest amount on a loan product; days of grace before the first repayment; the usual number of months.
$steps[] = ['Add the usual number of months to loan products', !$column('loan_products', 'usual_months'), 'ALTER TABLE loan_products ADD COLUMN usual_months SMALLINT UNSIGNED NULL DEFAULT NULL AFTER max_term'];
$steps[] = ['Add two weeks of grace before the first repayment', !$column('loan_products', 'first_repayment_days'), 'ALTER TABLE loan_products ADD COLUMN first_repayment_days SMALLINT UNSIGNED NULL DEFAULT 14 AFTER usual_months'];
$steps[] = ['Remove the smallest and largest amount of loan products', $column('loan_products', 'min_amount'), 'ALTER TABLE loan_products DROP CONSTRAINT ck_loan_products_amount, DROP COLUMN min_amount, DROP COLUMN max_amount'];
$steps[] = ['Record schema version 1.7.5', !$has('1.7.5'), "INSERT INTO schema_versions (version, description) VALUES ('1.7.5', 'Loan products without a smallest and largest amount; days of grace before the first repayment; usual number of months')"];

// Version 1.7.6: only the accountant and the General Manager pay out loans.
$new = !$has('1.7.6');
$steps[] = ['Take the payout of loans away from officers', $new, "DELETE x FROM role_permissions x JOIN roles r ON r.tenant_id = x.tenant_id AND r.id = x.role_id AND r.code = 'cashier' JOIN permissions p ON p.id = x.permission_id AND p.code = 'loans.disburse'"];
$steps[] = ['Take it away from the starting role Officer', $new, "DELETE x FROM role_template_permissions x JOIN role_templates r ON r.id = x.role_template_id AND r.code = 'cashier' JOIN permissions p ON p.id = x.permission_id AND p.code = 'loans.disburse'"];
$steps[] = ['Record schema version 1.7.6', $new, "INSERT INTO schema_versions (version, description) VALUES ('1.7.6', 'Loans are paid out by the accountant or the General Manager, not by officers')"];

// Version 1.7.7: salaries.
$new = !$has('1.7.7');
$steps[] = ['Add the table staff_pay', !$column('staff_pay', 'id'), <<<'SQL'
CREATE TABLE `staff_pay` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `branch_id` BIGINT UNSIGNED NOT NULL,
  `user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `full_name` VARCHAR(150) NOT NULL,
  `job_title` VARCHAR(100) NULL DEFAULT NULL,
  `basic` DECIMAL(19,4) NOT NULL,
  `allowances` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `ssnit_staff` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `income_tax` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `ssnit_company` DECIMAL(19,4) NOT NULL DEFAULT 0,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_by` BIGINT UNSIGNED NOT NULL,
  `updated_by` BIGINT UNSIGNED NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_staff_pay_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_staff_pay_user` (`tenant_id`,`user_id`),
  KEY `ix_staff_pay_branch` (`tenant_id`,`branch_id`),
  CONSTRAINT `fk_staff_pay_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_staff_pay_branch_id` FOREIGN KEY (`tenant_id`,`branch_id`) REFERENCES `branches` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_staff_pay_user_id` FOREIGN KEY (`tenant_id`,`user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_staff_pay_created_by` FOREIGN KEY (`tenant_id`,`created_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_staff_pay_updated_by` FOREIGN KEY (`tenant_id`,`updated_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_staff_pay_amounts` CHECK (basic > 0 AND allowances >= 0 AND ssnit_staff >= 0 AND income_tax >= 0 AND ssnit_company >= 0 AND basic + allowances > ssnit_staff + income_tax)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Present monthly pay of each staff member'
SQL];
$steps[] = ['Add the table salary_lines', !$column('salary_lines', 'id'), <<<'SQL'
CREATE TABLE `salary_lines` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `expense_id` BIGINT UNSIGNED NOT NULL,
  `staff_pay_id` BIGINT UNSIGNED NOT NULL,
  `pay_month` DATE NOT NULL,
  `full_name` VARCHAR(150) NOT NULL,
  `job_title` VARCHAR(100) NULL DEFAULT NULL,
  `basic` DECIMAL(19,4) NOT NULL,
  `allowances` DECIMAL(19,4) NOT NULL,
  `ssnit_staff` DECIMAL(19,4) NOT NULL,
  `income_tax` DECIMAL(19,4) NOT NULL,
  `ssnit_company` DECIMAL(19,4) NOT NULL,
  `net_pay` DECIMAL(19,4) NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_salary_lines_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_salary_lines_person` (`tenant_id`,`expense_id`,`staff_pay_id`),
  KEY `ix_salary_lines_month` (`tenant_id`,`pay_month`,`staff_pay_id`),
  KEY `ix_salary_lines_staff` (`tenant_id`,`staff_pay_id`),
  CONSTRAINT `fk_salary_lines_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_salary_lines_expense_id` FOREIGN KEY (`tenant_id`,`expense_id`) REFERENCES `expenses` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_salary_lines_staff_pay_id` FOREIGN KEY (`tenant_id`,`staff_pay_id`) REFERENCES `staff_pay` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_salary_lines_net` CHECK (net_pay > 0 AND net_pay = basic + allowances - ssnit_staff - income_tax)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='What each staff member was paid for a month; the payment is the expense'
SQL];
$steps[] = ['Remove trg_salary_lines_bu if it is there', $new, 'DROP TRIGGER IF EXISTS trg_salary_lines_bu'];
$steps[] = ['Remove trg_salary_lines_bd if it is there', $new, 'DROP TRIGGER IF EXISTS trg_salary_lines_bd'];
$steps[] = ['Protect paid salaries from changes', $new, <<<'SQL'
CREATE TRIGGER trg_salary_lines_bu BEFORE UPDATE ON `salary_lines` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: salary_lines is append-only';
END
SQL];
$steps[] = ['Protect paid salaries from deletion', $new, <<<'SQL'
CREATE TRIGGER trg_salary_lines_bd BEFORE DELETE ON `salary_lines` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: salary_lines is append-only';
END
SQL];
$steps[] = ['Add the rights for salaries', $new, "INSERT INTO permissions (code, module, action, scope, description) SELECT * FROM (SELECT 'salaries.view' AS a, 'salaries' AS b, 'view' AS c, 'tenant' AS d, 'View: salaries' AS e UNION ALL SELECT 'salaries.edit', 'salaries', 'edit', 'tenant', 'Edit: salaries') z WHERE NOT EXISTS (SELECT 1 FROM permissions p WHERE p.code = z.a)"];
$steps[] = ['Give them to the accountant and the General Manager', $new, "INSERT INTO role_permissions (tenant_id, role_id, permission_id) SELECT r.tenant_id, r.id, p.id FROM roles r JOIN permissions p ON p.code IN ('salaries.view','salaries.edit') WHERE r.code IN ('general_manager','accountant') AND NOT EXISTS (SELECT 1 FROM role_permissions x WHERE x.tenant_id = r.tenant_id AND x.role_id = r.id AND x.permission_id = p.id)"];
$steps[] = ['Give them to the same starting roles', $new, "INSERT INTO role_template_permissions (role_template_id, permission_id) SELECT r.id, p.id FROM role_templates r JOIN permissions p ON p.code IN ('salaries.view','salaries.edit') WHERE r.code IN ('general_manager','accountant') AND NOT EXISTS (SELECT 1 FROM role_template_permissions x WHERE x.role_template_id = r.id AND x.permission_id = p.id)"];
$steps[] = ['Record schema version 1.7.7', $new, "INSERT INTO schema_versions (version, description) VALUES ('1.7.7', 'Monthly pay of each staff member, sent for approval and paid as an expense of the branch; payslips')"];

// Version 1.7.8: no agents any more, the officer of the area does that work. Identity card and picture of staff. Passwords are changed every 90 days.
$new = !$has('1.7.8'); $agentTables = ['agent_commissions', 'agent_settlements', 'agent_transactions', 'agent_commission_rules', 'agent_wallets', 'agents'];
// The tables go only when nothing was ever recorded in them. Records of money are never deleted.
$used = 0; foreach ($agentTables as $a) { if ($new && (int) $one('SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?', [$a]) > 0) { $used += (int) $one("SELECT COUNT(*) FROM `$a`"); } }
if ($new && $used > 0) { echo "Agents have records here, so their tables and accounts are kept. Only the pages and the rights are gone.\n"; }
$hadAgent = $new && ($column('areas', 'agent_user_id') || !$has('1.3.5'));
$steps[] = ['Areas with an agent and no officer: the agent becomes the officer', $hadAgent, 'UPDATE areas SET cashier_user_id = agent_user_id WHERE cashier_user_id IS NULL AND agent_user_id IS NOT NULL'];
$steps[] = ['Areas have only an officer', $hadAgent, "ALTER TABLE `areas` DROP FOREIGN KEY `fk_areas_agent_user_id`, DROP KEY `fk_areas_agent_user_id`, DROP COLUMN `agent_user_id`, COMMENT = 'Areas where the institution works, each with its officer'"];
$steps[] = ['People who were agents become officers', $new, "INSERT INTO user_roles (tenant_id, user_id, role_id, data_scope, valid_from, valid_to, assigned_by) SELECT x.tenant_id, x.user_id, o.id, x.data_scope, x.valid_from, x.valid_to, x.assigned_by FROM user_roles x JOIN roles r ON r.tenant_id = x.tenant_id AND r.id = x.role_id AND r.code = 'agent' JOIN roles o ON o.tenant_id = x.tenant_id AND o.code = 'cashier' WHERE NOT EXISTS (SELECT 1 FROM user_roles y WHERE y.tenant_id = x.tenant_id AND y.user_id = x.user_id AND y.role_id = o.id)"];
$steps[] = ['They lose the role of agent', $new, "DELETE x FROM user_roles x JOIN roles r ON r.tenant_id = x.tenant_id AND r.id = x.role_id AND r.code = 'agent' WHERE EXISTS (SELECT 1 FROM roles o WHERE o.tenant_id = x.tenant_id AND o.code = 'cashier')"];
$rights = "p.module IN ('agents','agent_services','agent_settlements')";
$steps[] = ['Take the rights of agents out of the roles', $new, "DELETE x FROM role_permissions x JOIN permissions p ON p.id = x.permission_id WHERE $rights"];
$steps[] = ['Take them out of the starting roles', $new, "DELETE x FROM role_template_permissions x JOIN permissions p ON p.id = x.permission_id WHERE $rights"];
$steps[] = ['Remove the rights of agents', $new, "DELETE p FROM permissions p WHERE $rights"];
$steps[] = ['Empty the role of agent', $new, "DELETE x FROM role_permissions x JOIN roles r ON r.tenant_id = x.tenant_id AND r.id = x.role_id WHERE r.code = 'agent' AND NOT EXISTS (SELECT 1 FROM user_roles u WHERE u.tenant_id = r.tenant_id AND u.role_id = r.id)"];
$steps[] = ['Remove the role of agent where nothing refers to it', $new, "DELETE r FROM roles r WHERE r.code = 'agent' AND NOT EXISTS (SELECT 1 FROM user_roles u WHERE u.tenant_id = r.tenant_id AND u.role_id = r.id) AND NOT EXISTS (SELECT 1 FROM approval_policies a WHERE a.tenant_id = r.tenant_id AND r.id IN (a.level1_role_id, a.level2_role_id, a.level3_role_id)) AND NOT EXISTS (SELECT 1 FROM loan_product_stages s WHERE s.tenant_id = r.tenant_id AND s.role_id = r.id)"];
$steps[] = ['Remove agents from the plans', $new, "DELETE FROM plan_limits WHERE limit_key = 'agents'"];
$steps[] = ['Remove the approval rules for agents', $new, "DELETE FROM approval_policies WHERE action_code LIKE 'agent.%'"];
foreach ($agentTables as $a) { $steps[] = ["Remove the empty table $a", $new && $used === 0, "DROP TABLE IF EXISTS `$a`"]; }
$gone = $new && $used === 0;
$steps[] = ['Remove the posting accounts of agents', $gone, "DELETE m FROM gl_mappings m JOIN gl_mapping_keys k ON k.id = m.mapping_key_id WHERE k.mapping_key LIKE 'agent.%'"];
$steps[] = ['Remove them from the catalogue', $gone, "DELETE FROM gl_mapping_keys WHERE mapping_key LIKE 'agent.%'"];
$steps[] = ['New institutions start without accounts for agents', $gone, "DELETE FROM gl_account_templates WHERE code IN ('1170','2250','2260','5130') AND name LIKE 'Agent%' AND id NOT IN (SELECT default_template_id FROM gl_mapping_keys WHERE default_template_id IS NOT NULL)"];
$free = "g.code IN ('1170','2250','2260','5130') AND g.name LIKE 'Agent%'"; $links = '';
foreach ($gone ? $db->query("SELECT table_name AS t, column_name AS c FROM information_schema.key_column_usage WHERE table_schema = DATABASE() AND referenced_table_name = 'gl_accounts' AND referenced_column_name = 'id' AND table_name <> 'agent_wallets'")->fetchAll() : [] as $l) { if ($l['t'] === 'gl_mappings') { continue; } $links .= " AND NOT EXISTS (SELECT 1 FROM (SELECT tenant_id, `{$l['c']}` AS a FROM `{$l['t']}`) z{$l['t']} WHERE z{$l['t']}.tenant_id = g.tenant_id AND z{$l['t']}.a = g.id)"; }
$steps[] = ['Remove the accounts for agents that were never used', $gone, "DELETE g FROM gl_accounts g WHERE $free$links AND NOT EXISTS (SELECT 1 FROM gl_mappings m WHERE m.tenant_id = g.tenant_id AND m.gl_account_id = g.id)"];
$steps[] = ['Record the identity card and picture of staff', !$column('users', 'id_type'), 'ALTER TABLE `users` ADD COLUMN `id_type` VARCHAR(40) NULL DEFAULT NULL AFTER `date_of_birth`, ADD COLUMN `id_number` VARCHAR(60) NULL DEFAULT NULL AFTER `id_type`, ADD COLUMN `photo_path` VARCHAR(255) NULL DEFAULT NULL AFTER `id_number`, ADD CONSTRAINT `ck_users_id` CHECK ((id_type IS NULL) = (id_number IS NULL)), COMMENT = \'Staff of the institutions and their sign-in\''];
$steps[] = ['Passwords last 90 days in new institutions', $new, 'ALTER TABLE `tenant_settings` MODIFY `password_expiry_days` INT UNSIGNED NOT NULL DEFAULT 90'];
$steps[] = ['Passwords last 90 days in each institution that had no limit', $new, 'UPDATE tenant_settings SET password_expiry_days = 90 WHERE password_expiry_days = 0 OR password_expiry_days > 90'];
foreach (['users', 'platform_admins'] as $a) { $steps[] = ["The 90 days start today where the last change is not known: $a", $new, "UPDATE `$a` SET password_changed_at = UTC_TIMESTAMP() WHERE password_changed_at IS NULL AND password_hash IS NOT NULL"]; }
$steps[] = ['Record schema version 1.7.8', $new, "INSERT INTO schema_versions (version, description) VALUES ('1.7.8', 'Agents removed, the officer of the area does that work; identity card and picture of staff; passwords changed every 90 days')"];

// Version 1.7.9: changes of an institution to its settings wait for approval by the platform team.
$steps[] = ['Add the table institution_changes', !$column('institution_changes', 'id'), <<<'SQL'
CREATE TABLE `institution_changes` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `tenant_id` BIGINT UNSIGNED NOT NULL,
  `section` VARCHAR(20) NOT NULL,
  `before_data` LONGTEXT NOT NULL CHECK (JSON_VALID(before_data)),
  `after_data` LONGTEXT NOT NULL CHECK (JSON_VALID(after_data)),
  `status` ENUM('pending','approved','refused','withdrawn') NOT NULL DEFAULT 'pending',
  `open_section` VARCHAR(20) GENERATED ALWAYS AS (IF(status = 'pending', section, NULL)) STORED,
  `requested_by` BIGINT UNSIGNED NOT NULL,
  `decided_by` BIGINT UNSIGNED NULL DEFAULT NULL,
  `decided_at` DATETIME NULL DEFAULT NULL,
  `reason` VARCHAR(255) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_institution_changes_tenant_row` (`tenant_id`,`id`),
  UNIQUE KEY `uq_institution_changes_open` (`tenant_id`,`open_section`),
  KEY `ix_institution_changes_status_id` (`status`,`id`),
  KEY `ix_institution_changes_requested_by` (`tenant_id`,`requested_by`),
  KEY `ix_institution_changes_decided_by` (`decided_by`),
  CONSTRAINT `fk_institution_changes_tenant_id` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_institution_changes_requested_by` FOREIGN KEY (`tenant_id`,`requested_by`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `fk_institution_changes_decided_by` FOREIGN KEY (`decided_by`) REFERENCES `platform_admins` (`id`) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT `ck_institution_changes_decided` CHECK ((status = 'pending') = (decided_at IS NULL))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Changes to its settings that an institution asks for and the platform team approves or refuses'
SQL];
$steps[] = ['Protect the change requests against change', (int) $one("SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE() AND trigger_name = 'trg_institution_changes_bu'") === 0, <<<'SQL'
CREATE TRIGGER trg_institution_changes_bu BEFORE UPDATE ON `institution_changes` FOR EACH ROW
BEGIN
  IF OLD.status <> 'pending' OR NEW.tenant_id <> OLD.tenant_id OR NEW.section <> OLD.section OR NEW.before_data <> OLD.before_data OR NEW.after_data <> OLD.after_data OR NEW.requested_by <> OLD.requested_by THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: a change request can only be decided, once';
  END IF;
END
SQL];
$steps[] = ['Protect the change requests against removal', (int) $one("SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE() AND trigger_name = 'trg_institution_changes_bd'") === 0, <<<'SQL'
CREATE TRIGGER trg_institution_changes_bd BEFORE DELETE ON `institution_changes` FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'KUDIX: change requests are kept';
END
SQL];
$steps[] = ['Record schema version 1.7.9', !$has('1.7.9'), "INSERT INTO schema_versions (version, description) VALUES ('1.7.9', 'Changes of an institution to its settings wait for approval by the platform team; every institution starts with the same loan products')"];

$n = 0;
foreach ($steps as [$what, $needed, $sql]) {
    if (!$needed) { continue; } $n++; echo ($check ? 'Would do: ' : 'Doing: ') . "$what\n";
    if (!$check) { try { $db->exec($sql); } catch (PDOException $x) { stop("$what failed: " . $x->getMessage() . "\nEarlier steps are kept. Correct the cause and run this again."); } }
}
if ($plain) { echo "\nThe everyday database account cannot see the protections (triggers), so they are listed as missing. Add --admin-user to check them as well.\n"; }
echo $n === 0 ? "Nothing to change. The database is up to date.\n" : ($check ? "\n$n change(s) needed. Make a backup, then run this again with --admin-user.\n" : "\nDone. $n change(s) made.\n");

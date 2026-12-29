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

// Version 1.3.0: guarantee fund (GF), areas with their cashiers, guarantors of customers, and checks of deposits.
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Areas where the institution works, each with its cashier'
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
// Institutions registered from now on start with three roles: General Manager, Accountant and Cashier. Roles that already exist are not removed.
$steps[] = ['New institutions: take away the old starting roles', !$has('1.3.0'), 'DELETE FROM role_template_permissions'];
$steps[] = ['New institutions: clear the list of starting roles', !$has('1.3.0'), 'DELETE FROM role_templates'];
$steps[] = ['New institutions: three starting roles, part 1', !$has('1.3.0'), <<<'SQL'
INSERT INTO `role_templates` (`code`,`name`,`description`,`default_scope`) VALUES
('general_manager','General Manager','Approves loans, customers and accounting requests; manages areas, staff and settings','tenant'),
('accountant','Accountant','Accounts, journals, periods, statements, cash funding and deposit reconciliation','tenant'),
('cashier','Cashier','Customers, loan applications, GF deposits, loan repayments, own PAR and deposit reconciliation','tenant')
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
$steps[] = ['Add the table for what each cashier sent to the bank', !$column('cashier_bankings', 'id'), <<<'SQL'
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='What each cashier sent to the bank for a day, for the call over report. A check only, it moves no money. The latest row counts'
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
$steps[] = ['Record schema version 1.3.1', !$has('1.3.1'), "INSERT INTO schema_versions (version, description) VALUES ('1.3.1', 'Call over report: what each cashier sent to the bank')"];

// Version 1.3.2: cashiers take the cash to the bank and give the slip to the accountant. Amounts noted under 1.3.1 moved no money, so they count as cancelled.
$steps[] = ['Add the bank, the slip and the decision to what cashiers sent to the bank', !$column('cashier_bankings', 'status'), <<<'SQL'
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
  COMMENT='Cash a cashier took to the bank, for the day it was entered. The accountant receives the slip; then it leaves the till'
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
$steps[] = ['Record schema version 1.3.2', !$has('1.3.2'), "INSERT INTO schema_versions (version, description) VALUES ('1.3.2', 'Cash that cashiers take to the bank, with the slip for the accountant')"];

// Version 1.3.3: the bank slip comes first and shows GF and loan repayments, to compare with the entries. Older slips keep only their total.
$steps[] = ['Add GF and loan repayments to the bank slips', !$column('cashier_bankings', 'gf_amount'), <<<'SQL'
ALTER TABLE `cashier_bankings`
  ADD COLUMN `gf_amount` DECIMAL(19,4) NULL DEFAULT NULL AFTER `amount`,
  ADD COLUMN `loan_amount` DECIMAL(19,4) NULL DEFAULT NULL AFTER `gf_amount`,
  ADD CONSTRAINT `ck_cashier_bankings_parts` CHECK (gf_amount IS NULL OR (gf_amount >= 0 AND loan_amount >= 0 AND amount = gf_amount + loan_amount)),
  COMMENT='Collections a cashier took to the bank, from the bank slip: GF and loan repayments. The accountant confirms it when the entries of the day are equal'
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

// Version 1.3.5: collections come in cash only, from the cashier or the agent of the area. All three roles approve KYC.
$steps[] = ['Areas may have an agent beside the cashier', !$column('areas', 'agent_user_id'), 'ALTER TABLE `areas` ADD COLUMN `agent_user_id` BIGINT UNSIGNED NULL DEFAULT NULL AFTER `cashier_user_id`, ADD CONSTRAINT `fk_areas_agent_user_id` FOREIGN KEY (`tenant_id`,`agent_user_id`) REFERENCES `users` (`tenant_id`,`id`) ON DELETE RESTRICT ON UPDATE RESTRICT'];
$steps[] = ['Describe the areas', !$has('1.3.5'), "ALTER TABLE `areas` COMMENT = 'Areas where the institution works, each with its cashier and agent'"];
$steps[] = ['Describe the collections that cashiers hand in', !$has('1.3.5'), "ALTER TABLE `cashier_bankings` COMMENT = 'Collections a cashier handed in: GF and loan repayments. The accountant confirmed them against the entries of the day. Older rows may be bank slips'"];
foreach (['accountant', 'cashier'] as $role) {
    $steps[] = ["New institutions: $role may also approve KYC", !$has('1.3.5'), "INSERT IGNORE INTO role_template_permissions (role_template_id, permission_id) SELECT r.id, p.id FROM role_templates r JOIN permissions p ON p.code = 'kyc.review' WHERE r.code = '$role'"];
    $steps[] = ["Roles that exist: $role may also approve KYC", !$has('1.3.5'), "INSERT IGNORE INTO role_permissions (tenant_id, role_id, permission_id) SELECT r.tenant_id, r.id, p.id FROM roles r JOIN permissions p ON p.code = 'kyc.review' WHERE r.code = '$role'"];
}
$steps[] = ['Record schema version 1.3.5', !$has('1.3.5'), "INSERT INTO schema_versions (version, description) VALUES ('1.3.5', 'Collections in cash only, by the cashier or agent of the area; everyone approves KYC')"];

// Version 1.3.6: the General Manager may accept that cash of a cashier is missing, with a written reason.
$steps[] = ['Add the missing cash to what cashiers hand in', !$column('cashier_bankings', 'shortage'), 'ALTER TABLE `cashier_bankings` ADD COLUMN `shortage` DECIMAL(19,4) NOT NULL DEFAULT 0 AFTER `loan_amount`, ADD CONSTRAINT `ck_cashier_bankings_shortage` CHECK (shortage >= 0 AND shortage <= amount AND (shortage = 0 OR decision_note IS NOT NULL))'];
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
$steps[] = ['Record schema version 1.3.6', !$has('1.3.6'), "INSERT INTO schema_versions (version, description) VALUES ('1.3.6', 'Missing cash of a cashier, accepted by the General Manager with a reason')"];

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

$n = 0;
foreach ($steps as [$what, $needed, $sql]) {
    if (!$needed) { continue; } $n++; echo ($check ? 'Would do: ' : 'Doing: ') . "$what\n";
    if (!$check) { try { $db->exec($sql); } catch (PDOException $x) { stop("$what failed: " . $x->getMessage() . "\nEarlier steps are kept. Correct the cause and run this again."); } }
}
echo $n === 0 ? "Nothing to change. The database is up to date.\n" : ($check ? "\n$n change(s) needed. Make a backup, then run this again with --admin-user.\n" : "\nDone. $n change(s) made.\n");

<?php
// The wider set of thirteen roles that an institution can still build for itself. The older tests use it. Not part of the application.
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

/** Puts the thirteen roles in place of the three standard ones. Call it before an institution is added. */
function wide_roles(): void
{
    global $db; $db->exec('DELETE FROM role_template_permissions'); $db->exec('DELETE FROM role_templates');
    foreach (array_filter(array_map('trim', explode(";\n", WIDE_ROLES . "\n"))) as $sql) { $db->exec(rtrim($sql, ';')); }
}

/** Gives the first account of every institution the role that sets things up but does not post. */
function plain_admins(): void { run("UPDATE user_roles u JOIN roles g ON g.tenant_id = u.tenant_id AND g.id = u.role_id AND g.code = 'general_manager' JOIN roles a ON a.tenant_id = u.tenant_id AND a.code = 'tenant_admin' SET u.role_id = a.id"); }

const WIDE_ROLES = <<<'SQL'
INSERT INTO `role_templates` (`code`,`name`,`description`,`default_scope`) VALUES
('tenant_admin','Tenant Administrator','Configuration, staff and roles; no posting rights','tenant'),
('operations_manager','Operations Manager','Operational approvals and oversight','tenant'),
('branch_manager','Branch Manager','Branch approvals and performance','branch'),
('accountant','Accountant','Chart of accounts, journals, periods and statements','tenant'),
('cashier','Cashier','Vault and till funding','branch'),
('teller','Teller','Deposits, withdrawals and repayments within limits','own'),
('loan_officer','Loan Officer','Applications, assessment and follow-up','own'),
('credit_manager','Credit Manager','Loan approval, restructuring and recovery','tenant'),
('field_officer','Field Officer','Susu collections and remittance','own'),
('customer_service','Customer Service','Registration and enquiries','branch'),
('agent','Agent','Permitted agency services','own'),
('auditor','Auditor','Read-only access including audit events','tenant'),
('general_manager','General Manager','Every page and action, for an owner or manager; a second person still approves their requests','tenant');

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','settings.view','settings.edit','branches.view','branches.create','branches.edit','staff.view','staff.create','staff.edit','staff.suspend','roles.view','roles.create','roles.edit','roles.assign','audit.view','audit.export','support.view','support.create','support_access.view','support_access.approve','customers.view','savings_products.view','savings_products.create','savings_products.edit','susu_products.view','susu_products.create','susu_products.edit','routes.view','routes.create','routes.edit','loan_products.view','loan_products.create','loan_products.edit','tellers.view','tellers.create','tellers.edit','agents.view','accounts.view','gl_mappings.view','integrations.view','integrations.edit','integrations.test','messages.view','messages.create','messages.edit','messages.send','reports_customers.view','reports_savings.view','reports_loans.view','reports_cash.view','reports_financial.view','fixed_deposits.view','fixed_deposits.edit')
WHERE r.code = 'tenant_admin';

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','branches.view','staff.view','approvals.view','approvals.approve','support.view','customers.view','customers.approve','kyc.view','customer_notes.view','savings_products.view','savings_accounts.view','savings_accounts.approve','savings_transactions.view','savings_transactions.approve','savings_transactions.reverse','savings_interest.view','susu_products.view','susu_accounts.view','susu_collections.view','susu_collections.approve','susu_collections.reverse','susu_payouts.view','susu_payouts.approve','susu_payouts.reverse','routes.view','routes.create','routes.edit','remittances.view','remittances.approve','remittances.reverse','loan_products.view','loan_applications.view','loans.view','loans.approve','loans.reverse','loan_collateral.view','loan_recovery.view','tellers.view','teller_sessions.view','teller_sessions.approve','cash.view','cash.approve','cash.reverse','agents.view','agents.approve','agent_services.view','agent_settlements.view','agent_settlements.approve','agent_settlements.reverse','accounts.view','gl_mappings.view','journals.view','periods.view','bank_accounts.view','reconciliations.view','reconciliations.approve','fixed_deposits.view','fixed_deposits.approve','fixed_deposits.reverse','expenses.view','expenses.approve','expenses.reverse','other_income.view','other_income.approve','other_income.reverse','budgets.view','integrations.view','payments.view','payments.approve','payments.reconcile','messages.view','reports_customers.view','reports_customers.export','reports_savings.view','reports_savings.export','reports_loans.view','reports_loans.export','reports_cash.view','reports_cash.export','reports_financial.view','reports_financial.export','fixed_deposits.break','budgets.approve','payments.create','payments.export')
WHERE r.code = 'operations_manager';

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','branches.view','staff.view','approvals.view','approvals.approve','support.view','customers.view','customers.approve','kyc.view','kyc.review','customer_notes.view','savings_products.view','savings_accounts.view','savings_accounts.approve','savings_transactions.view','savings_transactions.approve','savings_interest.view','susu_products.view','susu_accounts.view','susu_collections.view','susu_collections.approve','susu_payouts.view','susu_payouts.approve','routes.view','routes.create','routes.edit','remittances.view','remittances.approve','loan_products.view','loan_applications.view','loan_applications.approve','loans.view','loan_collateral.view','loan_recovery.view','tellers.view','teller_sessions.view','teller_sessions.approve','cash.view','cash.approve','agents.view','agent_services.view','agent_settlements.view','accounts.view','bank_accounts.view','reconciliations.view','fixed_deposits.view','fixed_deposits.approve','expenses.view','expenses.approve','other_income.view','budgets.view','payments.view','messages.view','reports_customers.view','reports_customers.export','reports_savings.view','reports_savings.export','reports_loans.view','reports_loans.export','reports_cash.view','reports_cash.export','fixed_deposits.break','payments.create','payments.approve')
WHERE r.code = 'branch_manager';

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','approvals.view','savings_transactions.view','savings_interest.view','savings_interest.post','loans.view','accounts.view','accounts.create','accounts.edit','gl_mappings.view','gl_mappings.edit','journals.view','journals.create','journals.approve','journals.post','journals.reverse','journals.export','periods.view','periods.create','periods.close','bank_accounts.view','bank_accounts.create','bank_accounts.edit','reconciliations.view','reconciliations.create','reconciliations.approve','expenses.view','expenses.create','expenses.post','expenses.reverse','expenses.export','other_income.view','other_income.create','other_income.post','other_income.reverse','budgets.view','budgets.create','budgets.edit','payments.view','payments.reconcile','reports_customers.view','reports_customers.export','reports_savings.view','reports_savings.export','reports_loans.view','reports_loans.export','reports_cash.view','reports_cash.export','reports_financial.view','reports_financial.export','payments.create','payments.export')
WHERE r.code = 'accountant';

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','remittances.view','tellers.view','teller_sessions.view','teller_sessions.approve','cash.view','cash.transfer','reports_cash.view','payments.view','payments.create')
WHERE r.code = 'cashier';

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','customers.view','savings_accounts.view','savings_transactions.view','savings_transactions.deposit','savings_transactions.withdraw','savings_transactions.transfer','susu_accounts.view','susu_payouts.view','susu_payouts.create','remittances.view','remittances.create','loans.view','loans.repay','teller_sessions.view','teller_sessions.open','teller_sessions.close','cash.view','fixed_deposits.view','payments.view','payments.create')
WHERE r.code = 'teller';

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','customers.view','customers.create','kyc.view','kyc.upload','customer_notes.view','customer_notes.create','loan_products.view','loan_applications.view','loan_applications.create','loan_applications.edit','loan_applications.assess','loans.view','loan_collateral.view','loan_collateral.create','loan_collateral.edit','loan_recovery.view','loan_recovery.create','reports_loans.view')
WHERE r.code = 'loan_officer';

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','approvals.view','approvals.approve','customers.view','kyc.view','customer_notes.view','loan_products.view','loan_applications.view','loan_applications.edit','loan_applications.assess','loan_applications.approve','loan_applications.export','loans.view','loans.charge','loans.restructure','loans.write_off','loans.approve','loans.export','loan_collateral.view','loan_collateral.create','loan_collateral.edit','loan_collateral.release','loan_recovery.view','loan_recovery.create','reports_loans.view','reports_loans.export')
WHERE r.code = 'credit_manager';

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','customers.view','customers.create','susu_accounts.view','susu_accounts.create','susu_collections.view','susu_collections.create','routes.view','remittances.view','remittances.create')
WHERE r.code = 'field_officer';

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','customers.view','customers.create','customers.edit','kyc.view','kyc.upload','customer_notes.view','customer_notes.create','savings_products.view','savings_accounts.view','savings_accounts.create','savings_transactions.view','susu_accounts.view','susu_accounts.create','loan_applications.view','loans.view','fixed_deposits.view','fixed_deposits.create','payments.view','payments.create')
WHERE r.code = 'customer_service';

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','agent_services.view','agent_services.create','agent_settlements.view')
WHERE r.code = 'agent';

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.code IN ('dashboard.view','settings.view','branches.view','staff.view','roles.view','audit.view','audit.export','approvals.view','support.view','support_access.view','customers.view','kyc.view','customer_notes.view','savings_products.view','savings_accounts.view','savings_transactions.view','savings_interest.view','susu_products.view','susu_accounts.view','susu_collections.view','susu_payouts.view','routes.view','remittances.view','loan_products.view','loan_applications.view','loans.view','loan_collateral.view','loan_recovery.view','tellers.view','teller_sessions.view','cash.view','agents.view','agent_services.view','agent_settlements.view','accounts.view','gl_mappings.view','journals.view','periods.view','bank_accounts.view','reconciliations.view','fixed_deposits.view','expenses.view','other_income.view','budgets.view','integrations.view','payments.view','messages.view','reports_customers.view','reports_savings.view','reports_loans.view','reports_cash.view','reports_financial.view')
WHERE r.code = 'auditor';

INSERT INTO `role_template_permissions` (`role_template_id`,`permission_id`)
SELECT r.id, p.id FROM `role_templates` r JOIN `permissions` p ON p.scope = 'tenant'
WHERE r.code = 'general_manager';
SQL;

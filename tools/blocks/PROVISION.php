// Creates everything a new institution needs. Call inside a transaction.

/** Invitation for a tenant's staff member. Only for accounts that have never been activated. */
function tenant_invitation(int $tenantId, int $userId): string
{
    $token = bin2hex(random_bytes(32));
    q("UPDATE auth_tokens SET used_at = UTC_TIMESTAMP() WHERE account_type = 'tenant_user' AND account_id = ? AND used_at IS NULL", [$userId]);
    q("INSERT INTO auth_tokens (token_hash, purpose, account_type, account_id, tenant_id, expires_at, requested_ip) VALUES (?, 'invitation', 'tenant_user', ?, ?, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 48 HOUR), ?)", [hash('sha256', $token), $userId, $tenantId, client_ip()]);
    audit('user.invited', 'success', ['tenant_id' => $tenantId, 'target_type' => 'user', 'target_id' => $userId]);
    return rtrim($GLOBALS['config']['app_url'], '/') . '/tenant/reset_password.php?token=' . $token;
}
/** Code of the next institution: 100, then 200, 300 and so on. The locked row keeps two institutions from getting the same code, and a used code never comes back. */
function next_institution_code(): string
{
    q("INSERT IGNORE INTO platform_settings (setting_key, setting_value, description) VALUES ('next_institution_code', '100', 'Automatic number series')");
    $kept = (int) q("SELECT setting_value FROM platform_settings WHERE setting_key = 'next_institution_code' FOR UPDATE")->fetchColumn();
    $top = (int) q("SELECT COALESCE(MAX(CAST(code AS UNSIGNED)), 0) FROM tenants WHERE code REGEXP '^[0-9]{1,9}$'")->fetchColumn();
    $n = max(100, $kept, (intdiv($top, 100) + 1) * 100); q("UPDATE platform_settings SET setting_value = ? WHERE setting_key = 'next_institution_code'", [(string) ($n + 100)]); return (string) $n;
}
/** An email address, a phone number, a registration number and a licence number belong to one institution only. Call inside a transaction. */
function only_one_institution(array $v, int $except = 0): void
{
    q("SELECT setting_value FROM platform_settings WHERE setting_key = 'next_institution_code' FOR UPDATE");
    foreach (['email' => 'email address', 'phone' => 'phone number', 'registration_number' => 'registration number', 'licence_number' => 'licence number'] as $k => $what) {
        if ((string) ($v[$k] ?? '') !== '') { need(one("SELECT id FROM tenants WHERE $k = ? AND id <> ? LIMIT 1", [$v[$k], $except]) === null, "Another institution already uses that $what."); }
    }
}
// Loan products that every institution starts with. Code => [name, for whom, repaid, shortest and longest term in instalments, usual months, largest share of income in %, most penalty on one instalment in %].
// The interest rate stays blank, because it is entered on each application. The institution can change, switch off or add products afterwards.
const STARTER_LOANS = [
    'BIZ' => ['Business loan', 'individual', 'monthly', 2, 12, 6, 40, 10], 'MKT' => ['Market trader loan', 'individual', 'weekly', 8, 26, 3, 50, 20], 'SAL' => ['Salary loan', 'individual', 'monthly', 3, 18, 12, 50, 20], 'SOLI' => ['Group solidarity loan', 'group', 'monthly', 3, 12, 6, 50, 20], 'SME' => ['Small business loan', 'corporate', 'monthly', 3, 24, 12, 50, 20],
    'FARM' => ['Farm season loan', 'other', 'bullet', 2, 6, 6, 50, null], 'SCHOOL' => ['School fees loan', 'individual', 'monthly', 1, 4, 4, 50, 20], 'EMERG' => ['Emergency loan', 'other', 'monthly', 1, 3, 3, 50, 20], 'ASSET' => ['Asset loan', 'individual', 'monthly', 3, 18, 12, 40, 10], 'SUSU' => ['Susu loan', 'individual', 'weekly', 4, 26, 3, 50, 20],
    'PERS' => ['Personal loan', 'individual', 'monthly', 1, 24, 6, 40, 10], 'WORK' => ['Working capital loan', 'other', 'monthly', 1, 12, 6, 40, 10], 'GOV' => ['Government workers loan', 'individual', 'monthly', 3, 48, 12, 50, 20], 'FUNERAL' => ['Funeral loan', 'individual', 'monthly', 1, 12, 6, 50, 20], 'RENT' => ['Rent advance loan', 'individual', 'monthly', 1, 24, 12, 40, 10],
    'STUDENT' => ['Student loan', 'individual', 'monthly', 1, 24, 12, 40, 10], 'BUILD' => ['Building loan', 'other', 'monthly', 3, 60, 24, 40, 10], 'HOME' => ['Mortgage loan', 'individual', 'monthly', 12, 120, 60, 40, 10], 'LAND' => ['Land loan', 'other', 'monthly', 3, 36, 12, 40, 10], 'CAR' => ['Vehicle loan', 'other', 'monthly', 3, 48, 24, 40, 10],
    'MOTO' => ['Motorbike and tricycle loan', 'individual', 'monthly', 3, 24, 12, 40, 10], 'LPO' => ['Contract loan (LPO)', 'other', 'bullet', 1, 12, 3, 50, null], 'INVOICE' => ['Invoice loan', 'other', 'bullet', 1, 6, 3, 50, null], 'TOILET' => ['Toilet and water loan', 'other', 'monthly', 1, 24, 12, 50, 20], 'CHURCH' => ['Church loan', 'other', 'monthly', 3, 36, 12, 40, 10]];
/** Gives an institution the loan products above, each with one approval and its fees. Products it already has, by code, stay as they are. Call inside a transaction, after its chart of accounts exists. Returns how many were added. */
function starter_loans(int $t, string $currency, string $from): int
{
    global $db; $payable = q("SELECT id FROM gl_accounts WHERE tenant_id = ? AND code = '2210'", [$t])->fetchColumn() ?: null; $made = 0;
    q("INSERT IGNORE INTO number_sequences (tenant_id, sequence_key, prefix, pad_length, next_value) VALUES (?, 'fee', 'FEE-', 5, 1)", [$t]); $n = (int) q("SELECT next_value FROM number_sequences WHERE tenant_id = ? AND sequence_key = 'fee' FOR UPDATE", [$t])->fetchColumn();
    foreach (STARTER_LOANS as $code => [$name, $for, $paid, $min, $max, $months, $share, $cap]) {
        if (one('SELECT id FROM loan_products WHERE tenant_id = ? AND code = ?', [$t, $code]) !== null) { continue; } $made++; $sme = $code === 'SME';
        $v = ['tenant_id' => $t, 'code' => $code, 'name' => $name, 'loan_type' => $for, 'currency' => $currency, 'min_term' => $min, 'max_term' => $max, 'usual_months' => $months, 'first_repayment_days' => 14, 'repayment_frequency' => $paid, 'interest_method' => 'flat', 'interest_rate' => null, 'rate_period' => 'month', 'day_count' => 365, 'grace_type' => $sme ? 'principal' : 'none', 'grace_instalments' => $sme ? 1 : 0, 'non_working_day_rule' => 'next_day', 'income_recognition' => 'accrual', 'suspend_accrual_days' => 90,
            'allocation_strategy' => 'oldest_instalment', 'allocation_order' => 'penalty,fee,interest,principal', 'penalty_method' => $cap === null ? 'fixed' : 'percent_overdue', 'penalty_rate' => $cap === null ? null : '5', 'penalty_amount' => $cap === null ? '25' : null, 'penalty_grace_days' => 5, 'penalty_cap_percent' => $cap, 'early_settlement_rule' => 'rebate', 'rebate_percent' => '50', 'gf_percent' => '10', 'min_guarantors' => $for === 'group' ? 0 : 1, 'collateral_required' => $sme ? 1 : 0, 'eligibility_rules' => json_encode(['max_dsr' => "$share.000000"]), 'allow_refinance' => 0];
        q('INSERT INTO loan_products (' . implode(', ', array_keys($v)) . ') VALUES (' . implode(',', array_fill(0, count($v), '?')) . ')', array_values($v)); $id = (int) $db->lastInsertId();
        q("INSERT INTO loan_product_stages (tenant_id, loan_product_id, stage_no, stage_code, name, is_required) VALUES (?,?,1,'stage_1','Loan approval',1)", [$t, $id]);
        // The processing fee is paid before the application. Insurance of a salary loan is owed to the insurer and paid with the instalments.
        $fee = static function (string $what, string $event, string $rate, string $when, int|string|null $gl) use ($t, $id, $from, &$n): void { q("INSERT INTO fee_definitions (tenant_id, code, name, loan_product_id, event_code, calculation, rate, collection, income_gl_account_id, effective_from) VALUES (?,?,?,?,?,'percentage',?,?,?,?)", [$t, 'FEE-' . str_pad((string) $n++, 5, '0', STR_PAD_LEFT), $what, $id, $event, $rate, $when, $gl, $from]); };
        if ($code !== 'FARM') { $fee('Processing fee', 'loan_fee', '2', 'before_application', null); } if ($code === 'SAL' && $payable !== null) { $fee('Loan insurance', 'loan_insurance', '1', 'spread_over_instalments', $payable); }
    }
    q("UPDATE number_sequences SET next_value = ? WHERE tenant_id = ? AND sequence_key = 'fee'", [$n, $t]);
    return $made;
}
/** Creates an institution with all it needs to start. Returns [tenant ID, administrator user ID]. */
function provision_tenant(array $v, int $platformAdminId, string $today): array
{
    global $db;
    q("INSERT INTO tenants (code, name, legal_name, registration_number, licence_category, licence_number, email, phone, address, city, region, country_code, status, onboarded_at, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?, 'pending', UTC_TIMESTAMP(), ?)",
        [$v['code'], $v['name'], $v['legal_name'] ?: null, $v['registration_number'] ?: null, $v['licence_category'] ?: null, $v['licence_number'] ?: null, $v['email'], $v['phone'], $v['address'] ?: null, $v['city'] ?: null, $v['region'] ?: null, setting('default_country', 'GH'), $platformAdminId]);
    $t = (int) $db->lastInsertId();
    q('INSERT INTO tenant_settings (tenant_id, currency, timezone, locale, date_format, business_date) VALUES (?,?,?,?,?,?)', [$t, setting('default_currency', 'GHS'), setting('default_timezone', 'Africa/Accra'), setting('default_locale', 'en-GH'), setting('default_date_format', 'd/m/Y'), $today]);
    q("INSERT INTO branches (tenant_id, code, name, phone, address, city, region, is_head_office, opened_on) VALUES (?, 'HQ', 'Head Office', ?, ?, ?, ?, 1, ?)", [$t, $v['phone'], $v['address'] ?: null, $v['city'] ?: null, $v['region'] ?: null, $today]);
    $branch = (int) $db->lastInsertId();
    // Roles and permissions from the system templates.
    q('INSERT INTO roles (tenant_id, code, name, description, is_system) SELECT ?, code, name, description, 1 FROM role_templates', [$t]);
    q('INSERT INTO role_permissions (tenant_id, role_id, permission_id) SELECT r.tenant_id, r.id, p.permission_id FROM roles r JOIN role_templates x ON x.code = r.code JOIN role_template_permissions p ON p.role_template_id = x.id WHERE r.tenant_id = ?', [$t]);
    // Editable starter chart of accounts, its hierarchy and the default mappings.
    q('INSERT INTO gl_accounts (tenant_id, code, name, account_type, normal_side, is_header, is_control, cash_flow_category) SELECT ?, code, name, account_type, normal_side, is_header, is_control, cash_flow_category FROM gl_account_templates ORDER BY code', [$t]);
    q('UPDATE gl_accounts a JOIN gl_account_templates x ON x.code = a.code JOIN gl_accounts p ON p.tenant_id = a.tenant_id AND p.code = x.parent_code SET a.parent_id = p.id WHERE a.tenant_id = ?', [$t]);
    q('INSERT INTO gl_mappings (tenant_id, mapping_key_id, gl_account_id, effective_from) SELECT ?, k.id, a.id, ? FROM gl_mapping_keys k JOIN gl_account_templates x ON x.id = k.default_template_id JOIN gl_accounts a ON a.tenant_id = ? AND a.code = x.code', [$t, $today, $t]);
    // The guaranteed fund: its own product, and its own ledger account.
    q("INSERT INTO savings_products (tenant_id, code, name, category, is_guarantee_fund, currency, interest_method, interest_frequency) VALUES (?, 'GF', 'Guaranteed fund', 'special', 1, ?, 'none', 'none')", [$t, setting('default_currency', 'GHS')]);
    q("INSERT INTO gl_mappings (tenant_id, mapping_key_id, gl_account_id, savings_product_id, effective_from) SELECT ?, k.id, a.id, ?, ? FROM gl_mapping_keys k JOIN gl_accounts a ON a.tenant_id = ? AND a.code = '2115' WHERE k.mapping_key = 'savings.control'", [$t, (int) $db->lastInsertId(), $today, $t]);
    starter_loans($t, setting('default_currency', 'GHS'), $today);
    // The first person is the General Manager, who creates all other staff. The person chooses a password from a single-use link.
    q('INSERT INTO users (tenant_id, home_branch_id, username, full_name, email, phone, job_title) VALUES (?,?,?,?,?,?,?)', [$t, $branch, $v['admin_username'], $v['admin_name'], $v['admin_email'], $v['admin_phone'] ?: null, 'General Manager']);
    $u = (int) $db->lastInsertId();
    q("INSERT INTO user_roles (tenant_id, user_id, role_id, data_scope) SELECT tenant_id, ?, id, 'tenant' FROM roles WHERE tenant_id = ? AND code = 'general_manager'", [$u, $t]);
    q('INSERT INTO user_branches (tenant_id, user_id, branch_id) VALUES (?,?,?)', [$t, $u, $branch]);
    // Subscription: a trial when the plan has one, otherwise an invoice due today.
    $p = one('SELECT * FROM subscription_plans WHERE id = ? AND is_active = 1', [$v['plan_id']]);
    need($p !== null, 'Choose an active plan.');
    $trial = (int) $p['trial_days'] > 0; $end = $trial ? shift_days($today, (int) $p['trial_days'] - 1) : shift_days($today, -1);
    q('INSERT INTO subscriptions (tenant_id, plan_id, billing_cycle, price, currency, status, starts_on, trial_ends_on, current_period_end, auto_renew) VALUES (?,?,?,?,?,?,?,?,?,1)', [$t, $p['id'], $v['billing_cycle'], $v['billing_cycle'] === 'annual' ? $p['annual_price'] : $p['monthly_price'], $p['currency'], $trial ? 'trial' : 'active', $today, $trial ? $end : null, $end]);
    tell_institution($t, 'account.created', ['plan' => $p['name'], 'admin' => $v['admin_name'], 'period' => $trial ? 'The free trial ends on ' . long_date($end) . ".\n\n" : ''], (string) $t);
    refresh_subscription($t, $today);
    $over = limits_exceeded($t, (int) $p['id']); need($over === [], 'This plan is too small to start with: ' . implode(', ', $over) . '.');
    audit('tenant.created', 'success', ['target_type' => 'tenant', 'target_id' => $t, 'after' => ['code' => $v['code'], 'name' => $v['name'], 'plan' => $p['code']]]);
    return [$t, $u];
}

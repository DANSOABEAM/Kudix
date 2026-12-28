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
/** Returns [tenant ID, administrator user ID]. */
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
    // The guarantee fund (GF): its own product, and its own ledger account.
    q("INSERT INTO savings_products (tenant_id, code, name, category, is_guarantee_fund, currency, interest_method, interest_frequency) VALUES (?, 'GF', 'Guarantee fund (GF)', 'special', 1, ?, 'none', 'none')", [$t, setting('default_currency', 'GHS')]);
    q("INSERT INTO gl_mappings (tenant_id, mapping_key_id, gl_account_id, savings_product_id, effective_from) SELECT ?, k.id, a.id, ?, ? FROM gl_mapping_keys k JOIN gl_accounts a ON a.tenant_id = ? AND a.code = '2115' WHERE k.mapping_key = 'savings.control'", [$t, (int) $db->lastInsertId(), $today, $t]);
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

// Subscription rules. KUDIX billing is separate from every tenant's banking ledger.
//
//  * An invoice covers the period after the current one and is due when that period starts.
//  * Paying it in full extends access to the end of the invoiced period.
//  * Unpaid at period end: grace for the plan's grace days, then read-only. Nothing is deleted.
//  * Renewing after expiry starts a new period on the renewal date.
//  * A plan change applies its limits at once and its price from the next invoice. No part-period
//    charge or refund is calculated.
//  * A manual suspension is never lifted by a payment.

const PLAN_QUANTITIES = ['branches' => 'Branches', 'users' => 'Staff accounts', 'customers' => 'Customers', 'storage_mb' => 'Document storage (MB)'];
const PLAN_MODULES = ['savings' => 'Savings', 'susu' => 'Susu collection', 'loans' => 'Loans', 'tellers' => 'Teller and cash', 'agents' => 'Agency banking', 'accounting' => 'Accounting', 'fixed_deposits' => 'Fixed deposits', 'expenses' => 'Expenses', 'payments' => 'Payment integrations', 'messaging' => 'SMS and email', 'ussd' => 'USSD', 'customer_portal' => 'Customer portal'];

function setting(string $key, string $default = ''): string
{
    $v = q('SELECT setting_value FROM platform_settings WHERE setting_key = ?', [$key])->fetchColumn();
    return $v === false || $v === null || $v === '' ? $default : (string) $v;
}
function platform_today(): string { return (new DateTimeImmutable('now', new DateTimeZone(setting('default_timezone', 'Africa/Accra'))))->format('Y-m-d'); }
function shift_days(string $date, int $days): string { return (new DateTimeImmutable($date))->modify(($days >= 0 ? '+' : '') . $days . ' days')->format('Y-m-d'); }
/** Last day of a period. Month ends are kept inside the target month. */
function period_end(string $start, string $cycle): string
{
    $s = new DateTimeImmutable($start); $target = $s->modify('first day of this month')->modify($cycle === 'annual' ? '+12 months' : '+1 month');
    return $target->setDate((int) $target->format('Y'), (int) $target->format('n'), min((int) $s->format('j'), (int) $target->format('t')))->modify('-1 day')->format('Y-m-d');
}
/** Next number in a platform series. The row lock prevents gaps and duplicates. */
function next_number(string $series, string $prefix): string
{
    q('INSERT IGNORE INTO platform_settings (setting_key, setting_value, description) VALUES (?, ?, ?)', ["next_$series", '1', 'Automatic number series']);
    $n = (int) q('SELECT setting_value FROM platform_settings WHERE setting_key = ? FOR UPDATE', ["next_$series"])->fetchColumn();
    q('UPDATE platform_settings SET setting_value = ? WHERE setting_key = ?', [(string) ($n + 1), "next_$series"]);
    return $prefix . '-' . str_pad((string) $n, 6, '0', STR_PAD_LEFT);
}
/** Every billing change locks the tenant first, so changes to one tenant happen one at a time. */
function lock_tenant(int $id): array
{
    $t = one('SELECT * FROM tenants WHERE id = ? FOR UPDATE', [$id]);
    if ($t === null) { throw new DomainException('That institution was not found.'); }
    return $t;
}
function latest_subscription(int $tenantId): ?array
{
    return one("SELECT s.*, p.name AS plan_name, p.grace_days, p.is_active AS plan_active FROM subscriptions s JOIN subscription_plans p ON p.id = s.plan_id WHERE s.tenant_id = ? AND s.status <> 'superseded' ORDER BY s.id DESC LIMIT 1", [$tenantId]);
}
function open_invoice(int $tenantId): ?array { return one("SELECT * FROM subscription_invoices WHERE tenant_id = ? AND status IN ('issued','part_paid','overdue') ORDER BY period_start, id LIMIT 1", [$tenantId]); }

function issue_invoice(array $sub, string $start, string $today): int
{
    if (open_invoice((int) $sub['tenant_id']) !== null) { throw new DomainException('There is already an unpaid invoice for this institution.'); }
    $rate = setting('billing_tax_rate', '0'); $net = bcadd($sub['price'], '0', 2);
    $tax = bcadd(bcdiv(bcmul($net, $rate, 8), '100', 8), '0.005', 2); $total = bcadd($net, $tax, 2); $free = bccomp($total, '0', 2) === 0;
    q('INSERT INTO subscription_invoices (tenant_id, subscription_id, invoice_number, issue_date, due_date, period_start, period_end, currency, subtotal, tax_amount, total_amount, status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
        [$sub['tenant_id'], $sub['id'], next_number('invoice_number', 'KDX-INV'), $today, max($today, $start), $start, period_end($start, $sub['billing_cycle']), $sub['currency'], $net, $tax, $total, $free ? 'paid' : 'issued']);
    $id = (int) $GLOBALS['db']->lastInsertId();
    audit('invoice.issued', 'success', ['target_type' => 'subscription_invoice', 'target_id' => $id, 'after' => ['tenant_id' => $sub['tenant_id'], 'total' => $total, 'currency' => $sub['currency']]]);
    $how = setting('billing_payment_instructions'); if (!$free) { tell_institution((int) $sub['tenant_id'], 'plan.invoice', ['number' => q('SELECT invoice_number FROM subscription_invoices WHERE id = ?', [$id])->fetchColumn(), 'amount' => money($total, $sub['currency']), 'from' => long_date($start), 'to' => long_date(period_end($start, $sub['billing_cycle'])), 'due' => long_date(max($today, $start)), 'how' => $how === '' ? '' : "\n\nHow to pay:\n$how"], (string) $id); }
    if ($free) { q('UPDATE subscriptions SET current_period_end = GREATEST(current_period_end, ?) WHERE id = ?', [period_end($start, $sub['billing_cycle']), $sub['id']]); }
    return $id;
}
/** Cancels unpaid invoices before a plan change or fresh renewal. Part-paid invoices must be settled first. */
function void_unpaid(int $tenantId): void
{
    foreach (q("SELECT id, invoice_number, paid_amount FROM subscription_invoices WHERE tenant_id = ? AND status IN ('issued','part_paid','overdue') FOR UPDATE", [$tenantId])->fetchAll() as $i) {
        if (bccomp($i['paid_amount'], '0', 4) > 0) { throw new DomainException("Invoice {$i['invoice_number']} is part paid. Complete or reverse its payment first."); }
        q("UPDATE subscription_invoices SET status = 'void' WHERE id = ?", [$i['id']]);
        audit('invoice.voided', 'success', ['target_type' => 'subscription_invoice', 'target_id' => $i['id']]); tell_institution($tenantId, 'plan.void', ['number' => $i['invoice_number']], (string) $i['id']);
    }
}
/** Brings a tenant's subscription, invoices and access up to date. Safe to run any number of times. */
function refresh_subscription(int $tenantId, string $today): void
{
    $tenant = lock_tenant($tenantId);
    for ($turn = 0; $turn < 3; $turn++) {
        $s = latest_subscription($tenantId);
        if ($s === null) { return; }
        if ($s['status'] === 'cancelled') { $new = 'cancelled'; $graceEnd = null; break; }
        $end = $s['current_period_end']; $lead = (int) setting('invoice_lead_days', '7'); $live = in_array($s['status'], ['trial', 'active', 'grace'], true); $graceEnd = null;
        if ($live && $s['auto_renew'] && $s['cancelled_at'] === null && !in_array($tenant['status'], ['suspended', 'archived'], true) && $today >= shift_days($end, -$lead) && open_invoice($tenantId) === null) {
            // After a long gap the invoice still covers the period that directly follows the last one.
            issue_invoice($s, shift_days($end, 1), $today);
            if (bccomp($s['price'], '0', 2) === 0 && $turn < 2) { continue; }
        }
        if ($today <= $end) { $new = $s['trial_ends_on'] !== null && $end === $s['trial_ends_on'] ? 'trial' : 'active'; }
        elseif ($s['cancelled_at'] !== null) { $new = 'cancelled'; }
        else { $graceEnd = shift_days($end, (int) $s['grace_days']); $new = $today <= $graceEnd ? 'grace' : 'expired'; }
        break;
    }
    if ($new !== $s['status'] || $graceEnd !== $s['grace_ends_on']) {
        q('UPDATE subscriptions SET status = ?, grace_ends_on = ? WHERE id = ?', [$new, $graceEnd, $s['id']]);
        if ($new !== $s['status']) { audit('subscription.status_changed', 'success', ['target_type' => 'subscription', 'target_id' => $s['id'], 'before' => ['status' => $s['status']], 'after' => ['status' => $new, 'tenant_id' => $tenantId]]); }
        // A payment has an email of its own. A new institution without a trial starts with an invoice, so its first day is no news.
        $tell = ['grace' => 'plan.grace', 'expired' => 'plan.read_only', 'cancelled' => 'plan.ended'][$new] ?? null;
        if ($tell !== null && $new !== $s['status'] && !in_array($tenant['status'], ['suspended', 'archived'], true) && ($new !== 'grace' || $s['starts_on'] <= $s['current_period_end'])) { tell_institution($tenantId, $tell, ['end' => long_date($s['current_period_end']), 'last' => long_date($graceEnd)], $s['current_period_end']); }
    }
    q("UPDATE subscription_invoices SET status = 'overdue' WHERE tenant_id = ? AND status IN ('issued','part_paid') AND due_date < ?", [$tenantId, $today]);
    if (!in_array($tenant['status'], ['suspended', 'archived'], true)) {
        $access = ['trial' => 'trial', 'active' => 'active', 'grace' => 'grace'][$new] ?? 'read_only';
        if ($access !== $tenant['status']) { q('UPDATE tenants SET status = ?, status_reason = NULL WHERE id = ?', [$access, $tenantId]); }
    }
}
/** Recalculates an invoice after a payment or reversal, then the access period. */
function settle_invoice(int $invoiceId, string $today): void
{
    $i = one('SELECT * FROM subscription_invoices WHERE id = ? FOR UPDATE', [$invoiceId]);
    $paid = (string) q('SELECT COALESCE(SUM(CASE WHEN reversal_of_id IS NULL THEN amount ELSE -amount END), 0) FROM subscription_payments WHERE tenant_id = ? AND invoice_id = ?', [$i['tenant_id'], $invoiceId])->fetchColumn();
    $full = bccomp($paid, $i['total_amount'], 4) === 0; $was = $i['status'] === 'paid';
    q('UPDATE subscription_invoices SET paid_amount = ?, status = ? WHERE id = ?', [$paid, $full ? 'paid' : ($i['due_date'] < $today ? 'overdue' : (bccomp($paid, '0', 4) > 0 ? 'part_paid' : 'issued')), $invoiceId]);
    $s = latest_subscription((int) $i['tenant_id']);
    if ($full && !$was && $s !== null) {
        $renewed = $s['status'] === 'cancelled' ? ", cancelled_at = NULL, status = 'expired'" : '';
        q("UPDATE subscriptions SET current_period_end = GREATEST(current_period_end, ?)$renewed WHERE id = ?", [$i['period_end'], $s['id']]);
    } elseif ($was && !$full && $s !== null && $s['current_period_end'] === $i['period_end']) {
        q('UPDATE subscriptions SET current_period_end = ? WHERE id = ?', [shift_days($i['period_start'], -1), $s['id']]);
    }
    refresh_subscription((int) $i['tenant_id'], $today);
}
function plan_limits(int $planId): array { $r = []; foreach (q('SELECT * FROM plan_limits WHERE plan_id = ?', [$planId]) as $l) { $r[$l['limit_key']] = $l; } return $r; }
function tenant_usage(int $t): array
{
    $r = one("SELECT (SELECT COUNT(*) FROM branches WHERE tenant_id = ? AND status <> 'closed') AS branches, (SELECT COUNT(*) FROM users WHERE tenant_id = ? AND status <> 'archived') AS users,
        (SELECT COUNT(*) FROM customers WHERE tenant_id = ? AND status <> 'closed') AS customers,
        (SELECT COALESCE(SUM(size_bytes),0) FROM customer_documents WHERE tenant_id = ?) + (SELECT COALESCE(SUM(size_bytes),0) FROM loan_documents WHERE tenant_id = ?) AS bytes", [$t, $t, $t, $t, $t]);
    return ['branches' => (int) $r['branches'], 'users' => (int) $r['users'], 'customers' => (int) $r['customers'], 'storage_mb' => (int) ceil($r['bytes'] / 1048576)];
}
/** Lists each limit that current usage would exceed. */
function limits_exceeded(int $tenantId, int $planId): array
{
    $limits = plan_limits($planId); $over = [];
    foreach (tenant_usage($tenantId) as $k => $used) { $l = $limits[$k] ?? null; if ($l === null || (!$l['is_unlimited'] && $used > (int) $l['limit_value'])) { $over[] = PLAN_QUANTITIES[$k] . ' (' . $used . ' in use, limit ' . ($l['limit_value'] ?? 'not set') . ')'; } }
    return $over;
}
/** Refuses an addition that would pass the plan limit. Call after lock_tenant(). */
function need_capacity(int $tenantId, string $key, int $more = 1): void
{
    $s = latest_subscription($tenantId); $l = $s === null ? null : (plan_limits((int) $s['plan_id'])[$key] ?? null);
    need($l !== null && ($l['is_unlimited'] || tenant_usage($tenantId)[$key] + $more <= (int) $l['limit_value']), 'Your plan allows ' . number_format((int) ($l['limit_value'] ?? 0)) . ' ' . strtolower(PLAN_QUANTITIES[$key]) . '. Contact KUDIX to upgrade.');
}

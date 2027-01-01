<?php
declare(strict_types=1);
/**
 * KUDIX MICRO BANKING: jobs/subscriptions.php
 * Daily job: issues renewal invoices, marks overdue invoices and moves expired institutions through
 * grace to read-only. Run once a day from the command line; extra runs change nothing.
 *
 *   php jobs/subscriptions.php
 */
const KUDIX_JOB = 'subscriptions';
const KUDIX_IS_TENANT = false;

// KUDIX:BLOCK JOBCORE START
// Base for scheduled jobs and provider notices: configuration, PDO connection, log and audit. There is no signed-in person.

if (PHP_SAPI !== 'cli' && !defined('KUDIX_WEBHOOK')) { http_response_code(404); exit; } if (PHP_SAPI !== 'cli') { ini_set('display_errors', '0'); }
define('KUDIX_REQUEST_ID', bin2hex(random_bytes(8)));
define('KUDIX_PRIVATE_DIR', rtrim((string) (getenv('KUDIX_PRIVATE') ?: ($_SERVER['KUDIX_PRIVATE'] ?? dirname(__DIR__, 3) . '/kudix_private')), '/\\'));
error_reporting(E_ALL);
set_error_handler(static function (int $no, string $msg, string $file, int $line): bool { if (!(error_reporting() & $no)) { return false; } throw new ErrorException($msg, 0, $no, $file, $line); });

function kudix_log(string $level, string $message): void { error_log(gmdate('Y-m-d\TH:i:s\Z') . " [$level] [" . KUDIX_REQUEST_ID . '] ' . KUDIX_JOB . ' ' . str_replace(["\r", "\n"], ' ', $message) . "\n", 3, KUDIX_PRIVATE_DIR . '/logs/kudix-' . gmdate('Y-m-d') . '.log'); }

$config = is_file(KUDIX_PRIVATE_DIR . '/kudix.json') ? json_decode((string) file_get_contents(KUDIX_PRIVATE_DIR . '/kudix.json'), true) : null;
if (!is_array($config)) { if (PHP_SAPI !== 'cli') { http_response_code(503); exit; } fwrite(STDERR, "KUDIX is not set up yet. Run tools/setup.php first.\n"); exit(1); }
$isProduction = ($config['environment'] ?? 'production') !== 'development';
$db = new PDO(sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $config['db']['host'], (int) ($config['db']['port'] ?? 3306), $config['db']['name']), $config['db']['user'], $config['db']['password'],
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::ATTR_EMULATE_PREPARES => false]);
$db->exec("SET time_zone = '+00:00', sql_mode = 'STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'");

function q(string $sql, array $params = []): PDOStatement
{
    $s = $GLOBALS['db']->prepare($sql);
    foreach (array_values($params) as $i => $v) { $s->bindValue($i + 1, is_bool($v) ? (int) $v : $v, is_int($v) || is_bool($v) ? PDO::PARAM_INT : ($v === null ? PDO::PARAM_NULL : PDO::PARAM_STR)); }
    $s->execute(); return $s;
}
function date_style(): string { return $GLOBALS['kudixDateFormat'] ?? 'd M Y'; }
function flash(string $type, string $message): void { $GLOBALS['jobSaid'][] = $message; }
function input(string $name, int $max = 255, ?array $from = null): string { return ''; }
function one(string $sql, array $params = []): ?array { return q($sql, $params)->fetch() ?: null; }
function audit(string $action, string $result = 'success', array $o = []): void
{
    $json = static fn($v) => $v === null ? null : json_encode($v, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
    q("INSERT INTO audit_logs (tenant_id, branch_id, actor_type, actor_id, actor_name, action, target_type, target_id, result, reason, before_data, after_data, request_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", [$o['tenant_id'] ?? ($GLOBALS['kudixSystem'][0] ?? null), $o['branch_id'] ?? null, $o['actor'][0] ?? 'system', $o['actor'][1] ?? null, $o['actor'][2] ?? 'Job: ' . KUDIX_JOB, $action, $o['target_type'] ?? null, isset($o['target_id']) ? (string) $o['target_id'] : null, $result, $o['reason'] ?? null, $json($o['before'] ?? null), $json($o['after'] ?? null), KUDIX_REQUEST_ID]);
}
// KUDIX:BLOCK JOBCORE END

// KUDIX:BLOCK BILLING START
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
const PLAN_MODULES = ['savings' => 'Savings', 'susu' => 'Susu collection', 'loans' => 'Loans', 'tellers' => 'Teller and cash', 'accounting' => 'Accounting', 'fixed_deposits' => 'Fixed deposits', 'expenses' => 'Expenses', 'payments' => 'Payment integrations'];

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
// KUDIX:BLOCK BILLING END

// KUDIX:BLOCK FORMS START
// Form fields, validation, tables, money and CSV helpers.

/**
 * Runs a change in one transaction. A DomainException is a message for the user; nothing is saved.
 * Each read sees the latest saved data once its row is locked. When two changes block each other, one is repeated.
 */
function attempt(callable $work): bool
{
    global $db;
    for ($try = 1; ; $try++) {
        $db->exec('SET TRANSACTION ISOLATION LEVEL READ COMMITTED'); $db->beginTransaction();
        try { $work(); $db->commit(); return true; }
        catch (DomainException $x) { $db->rollBack(); flash('danger', $x->getMessage()); return false; }
        catch (Throwable $x) {
            if ($db->inTransaction()) { $db->rollBack(); } $code = $x instanceof PDOException ? (int) ($x->errorInfo[1] ?? 0) : 0;
            if ($code === 1213 && $try < 3) { usleep(random_int(20000, 90000)); continue; }
            if ($code === 1213 || $code === 1205) { kudix_log('warning', 'Database busy: ' . $x->getMessage()); flash('danger', 'The system was busy and nothing was saved. Please try again.'); return false; }
            throw $x;
        }
    }
}
function need(bool $ok, string $message): void { if (!$ok) { throw new DomainException($message); } }
function is_duplicate(PDOException $x): bool { return ($x->errorInfo[1] ?? 0) === 1062; }

/** Money as an exact decimal string, or null. Accepts thousands commas. */
function parse_money(string $v, int $decimals = 2): ?string
{
    $v = str_replace([',', ' '], '', $v);
    return preg_match('/^\d{1,13}(\.\d{1,' . $decimals . '})?$/', $v) ? bcadd($v, '0', 4) : null;
}
function money(mixed $v, string $currency = ''): string
{
    $v = bcadd((string) ($v ?? '0'), '0', 2); $neg = str_starts_with($v, '-'); [$w, $d] = explode('.', ltrim($v, '-'));
    return ($currency !== '' ? $currency . ' ' : '') . ($neg ? '-' : '') . strrev(implode(',', str_split(strrev($w), 3))) . '.' . $d;
}
function parse_date(string $v): ?string { $d = DateTimeImmutable::createFromFormat('!Y-m-d', $v); return $d !== false && $d->format('Y-m-d') === $v ? $v : null; }
function show_date(?string $d): string { return $d === null || $d === '' ? '-' : (new DateTimeImmutable($d))->format(date_style()); }
/** Ghana numbers become +233XXXXXXXXX. Other countries need the international form. */
function parse_phone(string $v, string $country = 'GH'): ?string
{
    $v = preg_replace('/[\s().-]/', '', $v);
    if ($country === 'GH' && preg_match('/^(?:\+?233|0)([2-9]\d{8})$/', $v, $m)) { return '+233' . $m[1]; }
    return $country !== 'GH' && preg_match('/^\+[1-9]\d{7,14}$/', $v) ? $v : null;
}

function field(string $name, string $label, mixed $value = '', string $type = 'text', array $attr = [], string $help = ''): string
{
    $id = 'f_' . preg_replace('/\W/', '_', $name) . (isset($attr['suffix']) ? '_' . $attr['suffix'] : ''); unset($attr['suffix']); $x = '';
    foreach ($attr as $k => $v) { if ($v === true) { $x .= ' ' . $k; } elseif ($v !== false && $v !== null) { $x .= ' ' . $k . '="' . e($v) . '"'; } }
    if ($help !== '') { $x .= ' aria-describedby="' . $id . '_help"'; }
    $control = $type === 'textarea' ? "<textarea class=\"form-control\" id=\"$id\" name=\"" . e($name) . "\"$x>" . e($value) . '</textarea>' : "<input class=\"form-control\" type=\"$type\" id=\"$id\" name=\"" . e($name) . '" value="' . e($value) . "\"$x>";
    return "<div class=\"k-field\"><label class=\"form-label\" for=\"$id\">" . e($label) . '</label>' . $control . ($help !== '' ? "<div class=\"form-text\" id=\"{$id}_help\">" . e($help) . '</div>' : '') . '</div>';
}
function choice(string $name, string $label, array $options, mixed $value = '', array $attr = [], string $help = ''): string
{
    $id = 'f_' . preg_replace('/\W/', '_', $name) . (isset($attr['suffix']) ? '_' . $attr['suffix'] : ''); $o = '';
    $one = static fn(int|string $k, mixed $v): string => '<option value="' . e($k) . '"' . ((string) $k === (string) $value ? ' selected' : '') . '>' . e($v) . '</option>';
    foreach ($options as $k => $v) { $o .= is_array($v) ? '<optgroup label="' . e($k) . '">' . implode('', array_map($one, array_keys($v), $v)) . '</optgroup>' : $one($k, $v); } // a list inside the list is a group with a heading
    return "<div class=\"k-field\"><label class=\"form-label\" for=\"$id\">" . e($label) . "</label><select class=\"form-select\" id=\"$id\" name=\"" . e($name) . '"' . (!empty($attr['required']) ? ' required' : '') . ">$o</select>" . ($help !== '' ? '<div class="form-text">' . e($help) . '</div>' : '') . '</div>';
}
/** Only the end of a bank account number is shown outside the page of the account itself. */
function mask_account(?string $n): string { $n = (string) $n; return mb_strlen($n) > 4 ? '•••• ' . mb_substr($n, -4) : $n; }
function badge(string $status): string
{
    $good = ['active', 'paid', 'resolved', 'published', 'approved', 'success', 'posted', 'executed', 'verified', 'held', 'disbursed', 'applied']; $warn = ['trial', 'grace', 'pending', 'invited', 'issued', 'part_paid', 'open', 'in_progress', 'waiting', 'requested', 'read_only', 'draft', 'submitted', 'pending_close', 'dormant', 'incomplete', 'due', 'initiated', 'in_review', 'pending_disbursement']; $bad = ['suspended', 'overdue', 'expired', 'locked', 'denied', 'failed', 'rejected', 'reversed', 'frozen', 'missed', 'in_arrears', 'written_off'];
    return '<span class="k-status ' . (in_array($status, $good, true) ? 'is-good' : (in_array($status, $bad, true) ? 'is-bad' : (in_array($status, $warn, true) ? 'is-warn' : ''))) . '">' . e(ucfirst(str_replace('_', ' ', $status))) . '</span>';
}
/** Returns [page number, SQL limit text]. */
function paging(int $total, int $per = 25): array { if (defined('KUDIX_EXCEL')) { $GLOBALS['kudixExcelAll'] = max($total, $GLOBALS['kudixExcelAll'] ?? 0); return [1, 1, ' LIMIT 5000']; } $pages = max(1, (int) ceil($total / $per)); $p = min($pages, max(1, (int) input('page', 8, $_GET))); return [$p, $pages, " LIMIT $per OFFSET " . ($p - 1) * $per]; }
function pager(int $page, int $pages, array $filters): string
{
    if ($pages < 2) { return ''; }
    $u = static fn(int $n) => e('?' . http_build_query(['page' => $n] + array_filter($filters, static fn($v) => $v !== '')));
    return '<nav class="k-pages" aria-label="Pages">' . ($page > 1 ? '<a class="btn btn-sm btn-outline-secondary" href="' . $u($page - 1) . '">Previous</a>' : '') . "<span>Page $page of $pages</span>" . ($page < $pages ? '<a class="btn btn-sm btn-outline-secondary" href="' . $u($page + 1) . '">Next</a>' : '') . '</nav>';
}
/** Sends a CSV with title and filters. Cells that look like formulas are neutralised. */
function send_csv(string $file, array $about, array $head, iterable $rows): never
{
    while (ob_get_level() > 0) { ob_end_clean(); }
    header('Content-Type: text/csv; charset=UTF-8'); header('Content-Disposition: attachment; filename="' . $file . '-' . gmdate('Ymd-His') . '.csv"');
    $out = fopen('php://output', 'w'); fwrite($out, "\xEF\xBB\xBF");
    $line = static fn(array $r) => fputcsv($out, array_map(static fn($v) => preg_match('/^[=+\-@\t\r]/', (string) $v) && !is_numeric($v) ? "'" . $v : (string) $v, array_values($r)), ',', '"', '');
    $line($about); $line($head); foreach ($rows as $r) { $line($r); }
    fclose($out); exit;
}
/** A reversed entry and its correction are shown nowhere. Whoever opens an old receipt or link only learns that it no longer counts. */
function hide_reversed(array $row): void
{
    if (($row['status'] ?? '') === 'reversed' || ($row['reversal_of_id'] ?? null) !== null) { kudix_stop(404, 'This entry was reversed', 'It no longer counts, so it is not shown any more. The audit log keeps who reversed it, when and why.'); }
}
/** A complete form for one action. $confirm asks before it is sent. */
function post_form(string $do, string $body, string $button, string $confirm = '', string $class = 'btn-primary', bool $files = false): string
{
    return '<form method="post"' . ($files ? ' enctype="multipart/form-data"' : '') . ($confirm !== '' ? ' data-confirm="' . e($confirm) . '" data-confirm-label="' . e($button) . '"' : '') . '>' . csrf_field() . '<input type="hidden" name="do" value="' . e($do) . '">' . $body . '<button class="btn ' . $class . '">' . e($button) . '</button></form>';
}
function check_box(string $name, string $label, bool $on = false, string $value = '1', bool $off = false): string { return '<label class="form-check k-field"><input class="form-check-input" type="checkbox" name="' . e($name) . '" value="' . e($value) . '"' . ($on ? ' checked' : '') . ($off ? ' disabled' : '') . '><span class="form-check-label">' . e($label) . '</span></label>'; }
// KUDIX:BLOCK FORMS END

// KUDIX:BLOCK INSTITUTION START
// Emails from KUDIX to an institution, at the address in its record.
//
//  * An email is written in the same transaction as the event, so it exists only when the event was saved. The messages job sends it.
//  * It never holds a password, a code, a link that lets someone sign in, or a record of a customer.
//  * The dedupe key makes a repeated event write its email once.

// Groups that the platform team can switch off under Emails to institutions.
const INSTITUTION_GROUPS = ['plan' => 'Plan, invoices and payments', 'account' => 'The account: opened, changed, suspended or archived', 'support' => 'Support tickets and support access', 'news' => 'Announcements', 'staff' => 'Changes to staff, roles and connections inside the institution'];
// Event => [group, subject, text]. Every text may also use {name} and {code}.
const INSTITUTION_EVENTS = [
    'account.created' => ['account', 'Welcome to KUDIX', "{name} now has an account in KUDIX MICRO BANKING.\n\nInstitution code: {code}\nPlan: {plan}\nAdministrator: {admin}\n\n{period}The administrator chooses a password from an invitation link and can then sign in."],
    'account.updated' => ['account', 'Your institution details were changed', "KUDIX changed these details of your institution: {what}."],
    'account.refused' => ['account', 'A change you asked for was not approved', "KUDIX did not approve this change to your institution: {what}.\n\nReason: {reason}"],
    'account.email' => ['account', 'Your KUDIX email address was changed', "Emails from KUDIX about {name} now go to {email}. This address no longer receives them."],
    'account.invited' => ['account', 'New invitation for an administrator', "KUDIX made a new invitation link for {admin}, an administrator of your institution. Older links no longer work."],
    'account.suspend' => ['account', 'Your KUDIX account is suspended', "KUDIX suspended the account of your institution. Nobody can sign in until it is active again. All records are kept.\n\nReason: {reason}"],
    'account.reactivate' => ['account', 'Your KUDIX account is active again', "The account of your institution was reactivated. Staff can sign in again.\n\nNote: {reason}"],
    'account.archive' => ['account', 'Your KUDIX account is archived', "The account of your institution was closed and archived. Nobody can sign in. The records are kept.\n\nReason: {reason}"],
    'account.restore' => ['account', 'Your KUDIX account was restored', "The account of your institution was taken out of the archive. It stays suspended until KUDIX reactivates it.\n\nNote: {reason}"],
    'plan.changed' => ['plan', 'Your KUDIX plan was changed', "Your plan is now {plan}, {price} {cycle}. Its limits apply from today and its price from the next invoice.\n\nThe plan before was {old}."],
    'plan.invoice' => ['plan', 'KUDIX invoice {number}', "Invoice {number} is ready.\n\nAmount: {amount}\nPeriod: {from} to {to}\nDue on: {due}{how}"],
    'plan.void' => ['plan', 'KUDIX invoice {number} was cancelled', "Invoice {number} was cancelled. Nothing has to be paid on it."],
    'plan.paid' => ['plan', 'Payment received for invoice {number}', "Thank you. We recorded your payment.\n\nInvoice: {number}\nAmount: {amount}\nPaid on: {paid}\nReference: {reference}\n\n{left}"],
    'plan.reversed' => ['plan', 'A payment on invoice {number} was reversed', "The payment of {amount} on invoice {number} was reversed. Still to pay: {left}.\n\nReason: {reason}"],
    'plan.ending' => ['plan', 'Your KUDIX subscription ends on {end}', "{which} ends on {end}. Please pay the invoice before then, so that work can go on without a break."],
    'plan.grace' => ['plan', 'Your KUDIX subscription is unpaid', "Your subscription ended on {end} and is unpaid. You can go on working until {last}. After that, records can be read but nothing new can be entered."],
    'plan.read_only' => ['plan', 'Your KUDIX account is now read-only', "Your subscription ended on {end} and the extra days are over. Records can be read, but nothing new can be entered. Paying the invoice restores full access at once."],
    'plan.cancelled' => ['plan', 'Your KUDIX subscription will end', "Your subscription was cancelled. You can use KUDIX until {end}. After that, records can be read but nothing new can be entered.\n\nReason: {reason}"],
    'plan.resumed' => ['plan', 'Your KUDIX subscription continues', "The cancellation of your subscription was taken back. It renews as before. The current period ends on {end}."],
    'plan.ended' => ['plan', 'Your KUDIX subscription has ended', "Your subscription ended on {end}, as it was cancelled. Records can be read, but nothing new can be entered."],
    'support.reply' => ['support', 'KUDIX answered ticket {ticket}', "There is a new answer to your ticket {ticket}, {subject}. Its status is {status}.\n\nRead and answer it in KUDIX under Support."],
    'support.status' => ['support', 'Ticket {ticket} is {status}', "Your ticket {ticket}, {subject}, is now {status}."],
    'support.asked' => ['support', 'KUDIX asks to look at your records', "{who} of KUDIX asks for read-only access to your records for {hours}.\n\nWhat they want to see: {areas}\nReason: {reason}\n\nNothing is open yet. Your administrator can approve or refuse it in KUDIX under Support."],
    'support.approve' => ['support', 'Support access was approved', "{who} approved read-only access to your records for the KUDIX team, for {hours}. It ends by itself. You can end it earlier in KUDIX under Support."],
    'support.deny' => ['support', 'Support access was refused', "{who} refused the request of the KUDIX team to see your records. Nothing was opened."],
    'support.end' => ['support', 'Support access has ended', "The KUDIX team can no longer see your records. {who} ended the access."],
    'support.expired' => ['support', 'Support access has ended', "The time for support access is over. The KUDIX team can no longer see your records."],
    'news.announcement' => ['news', '{title}', '{text}'],
    'staff.changed' => ['staff', 'Staff of your institution: a change', "{who} {what}."],
    'staff.connection' => ['staff', 'A connection of your institution was changed', "{who} {what}."],
];

/**
 * Queues an email to the institution. $to is only for another address than the one in its record, and $due for a later time (UTC).
 * Returns false when the group is switched off, there is no address, or the same email was queued before.
 */
function tell_institution(int $t, string $event, array $vars = [], ?string $key = null, ?string $to = null, ?string $due = null): bool
{
    static $off = null; $off ??= explode(',', (string) q("SELECT setting_value FROM platform_settings WHERE setting_key = 'institution_emails_off'")->fetchColumn());
    [$group, $subject, $text] = INSTITUTION_EVENTS[$event]; if (in_array($group, $off, true)) { return false; }
    $n = one('SELECT code, name, email FROM tenants WHERE id = ?', [$t]); $to ??= (string) ($n['email'] ?? ''); if (filter_var($to, FILTER_VALIDATE_EMAIL) === false) { return false; }
    $r = []; foreach ($vars + ['name' => $n['name'], 'code' => $n['code']] as $k => $v) { $r['{' . $k . '}'] = trim((string) $v, "\r\0"); }
    $body = "Dear {$n['name']},\n\n" . trim(strtr($text, $r)) . ($event === 'news.announcement' ? '' : "\n\nIf you did not expect this, contact KUDIX.") . "\n\nKUDIX MICRO BANKING\n" . rtrim((string) $GLOBALS['config']['app_url'], '/') . "/tenant/login.php\nInstitution code: {$n['code']}\n\nThis email went to the address in your institution's record.";
    try { return q('INSERT INTO institution_emails (tenant_id, event_code, recipient, subject, body, due_at, next_attempt_at, dedupe_key) VALUES (?,?,?,?,?, COALESCE(?, UTC_TIMESTAMP()), COALESCE(?, UTC_TIMESTAMP()), ?) ON DUPLICATE KEY UPDATE id = id', [$t, $event, $to, mb_substr(trim(preg_replace('/\s+/', ' ', strtr($subject, $r))), 0, 190), $body, $due, $due, $key === null ? null : substr("$event:$key", 0, 120)])->rowCount() === 1; }
    // The table came with schema 1.2.0. Until the database is upgraded, the work itself must go on.
    catch (PDOException $x) { if ($x->getCode() !== '42S02') { throw $x; } kudix_log('warning', "No email about $event: the database must be upgraded to 1.2.0"); return false; }
}
/** A date in words for an email, the same for every institution. */
function long_date(?string $d): string { return $d === null || $d === '' ? '-' : (new DateTimeImmutable($d))->format('j F Y'); }
/** Tells an institution what one of its own people changed in access or connections. */
function tell_own(int $t, string $event, string $what): void { tell_institution($t, $event, ['who' => $GLOBALS['kudixAccount']['full_name'] ?? 'KUDIX', 'what' => $what]); }
// KUDIX:BLOCK INSTITUTION END

if ((int) q("SELECT GET_LOCK(CONCAT('kudix_subscriptions_', MD5(DATABASE())), 0)")->fetchColumn() !== 1) { echo "Another run is in progress.\n"; exit(0); }
$today = platform_today(); $done = 0; $failed = 0;
q('INSERT INTO job_runs (job_name, business_date, started_at) VALUES (?, ?, UTC_TIMESTAMP())', [KUDIX_JOB, $today]); $run = (int) $db->lastInsertId();
// One transaction per institution, so a problem with one does not stop the others.
foreach (q("SELECT id FROM tenants WHERE status <> 'archived' ORDER BY id")->fetchAll(PDO::FETCH_COLUMN) as $id) {
    $db->beginTransaction();
    try { refresh_subscription((int) $id, $today); $db->commit(); $done++; }
    catch (Throwable $x) { $db->rollBack(); $failed++; kudix_log('error', "Tenant $id: " . get_class($x) . ': ' . $x->getMessage()); }
}
// An email 7, 3 and 1 day before a period ends, once for each step. The other emails belong to the change itself; see refresh_subscription().
$mailed = 0;
if (setting('reminder_emails', '1') === '1') {
    foreach (q("SELECT t.id, t.name, t.email, s.status, s.current_period_end, s.grace_ends_on, DATEDIFF(s.current_period_end, ?) AS days FROM subscriptions s JOIN tenants t ON t.id = s.tenant_id AND t.status IN ('trial','active') WHERE s.status IN ('trial','active') AND s.cancelled_at IS NULL AND t.email IS NOT NULL AND s.current_period_end BETWEEN ? AND DATE_ADD(?, INTERVAL 7 DAY)", [$today, $today, $today])->fetchAll() as $r) {
        $left = (int) $r['days']; $step = $left <= 1 ? '1' : ($left <= 3 ? '3' : '7'); $key = $r['current_period_end'] . ':' . $step;
        if (one("SELECT id FROM audit_logs WHERE tenant_id = ? AND action = 'subscription.reminder_sent' AND target_id = ? LIMIT 1", [$r['id'], $key]) !== null) { continue; }
        if (tell_institution((int) $r['id'], 'plan.ending', ['which' => $r['status'] === 'trial' ? 'Your free trial of KUDIX' : 'Your paid KUDIX period', 'end' => long_date($r['current_period_end'])], $key)) { audit('subscription.reminder_sent', 'success', ['tenant_id' => (int) $r['id'], 'target_type' => 'subscription', 'target_id' => $key]); $mailed++; }
    }
}
$over = q("SELECT id, tenant_id FROM support_access_grants WHERE status = 'approved' AND expires_at <= UTC_TIMESTAMP()")->fetchAll(); $ended = 0;
foreach ($over as $g) { if (q("UPDATE support_access_grants SET status = 'expired' WHERE tenant_id = ? AND id = ? AND status = 'approved'", [$g['tenant_id'], $g['id']])->rowCount() === 1) { $ended++; tell_institution((int) $g['tenant_id'], 'support.expired', [], (string) $g['id']); } }
q('UPDATE job_runs SET status = ?, finished_at = UTC_TIMESTAMP(), records_processed = ?, message = ? WHERE id = ?', [$failed === 0 ? 'succeeded' : 'failed', $done, $failed === 0 ? null : "$failed institution(s) failed; see the log", $run]);
q("SELECT RELEASE_LOCK(CONCAT('kudix_subscriptions_', MD5(DATABASE())))");
echo "$today: $done institution(s) checked, $failed failed, $ended support access grant(s) expired, $mailed reminder(s) written.\n";
exit($failed === 0 ? 0 : 1);

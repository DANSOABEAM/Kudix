<?php
/**
 * KUDIX Phase 4 test: plans, institutions, subscriptions, billing, support (command line only).
 *
 *   php tests/saas_test.php
 *
 * Same rules and settings as auth_test.php: it needs a freshly imported database whose name ends in "_test".
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$c = ['host' => getenv('KUDIX_TEST_HOST') ?: '127.0.0.1', 'port' => getenv('KUDIX_TEST_PORT') ?: '3306', 'name' => getenv('KUDIX_TEST_NAME') ?: 'kudix_web_test', 'user' => getenv('KUDIX_TEST_USER') ?: 'root', 'pass' => getenv('KUDIX_TEST_PASS') ?: ''];
if (!str_ends_with($c['name'], '_test')) { fwrite(STDERR, "Refusing to run: the database name must end in _test.\n"); exit(2); }
$db = new PDO("mysql:host={$c['host']};port={$c['port']};dbname={$c['name']};charset=utf8mb4", $c['user'], $c['pass'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
$db->exec("SET time_zone = '+00:00'");
if ((int) $db->query('SELECT (SELECT COUNT(*) FROM platform_admins) + (SELECT COUNT(*) FROM tenants)')->fetchColumn() > 0) { fwrite(STDERR, "Refusing to run: import database.sql into a new, empty test database first.\n"); exit(2); }
require __DIR__ . '/support.php';

$root = dirname(__DIR__); $dir = sys_get_temp_dir() . '/kudix_saas_test_' . bin2hex(random_bytes(4)); $server = null; $strong = 'Copper-river-lantern-58';
foreach (['', '/logs', '/outbox', '/sessions', '/uploads'] as $x) { mkdir($dir . $x); }
try {
    putenv("KUDIX_PRIVATE=$dir");
    $probe = stream_socket_server('tcp://127.0.0.1:0'); $port = (int) substr(strrchr(stream_socket_get_name($probe, false), ':'), 1); fclose($probe); $url = "http://127.0.0.1:$port";
    file_put_contents("$dir/kudix.json", json_encode(['environment' => 'development', 'app_url' => $url, 'app_key' => base64_encode(random_bytes(32)), 'db' => ['host' => $c['host'], 'port' => (int) $c['port'], 'name' => $c['name'], 'user' => $c['user'], 'password' => $c['pass']]]));
    $server = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", '-t', $root], [['pipe', 'r'], ['file', "$dir/server.txt", 'w'], ['file', "$dir/server.txt", 'a']], $pipes);
    for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) { usleep(100000); }
    $hash = password_hash($strong, PASSWORD_DEFAULT);
    $staff = static function (string $role, string $mail) use ($hash, $url, $strong): Browser { run("INSERT INTO platform_admins (platform_role_id, full_name, email, password_hash, status, must_change_password) SELECT id, ?, ?, ?, 'active', 0 FROM platform_roles WHERE code = ?", [ucfirst($role), $mail, $hash, $role]); $b = new Browser($url); $b->post('/super_admin/login.php', ['step' => 'password', 'username' => $mail, 'password' => $strong]); return $b; };
    $sa = $staff('super_admin', 'sa@example.invalid'); $help = $staff('platform_support', 'help@example.invalid'); $bill = $staff('platform_billing', 'bill@example.invalid');
    $job = static function () use ($root): string { $p = proc_open([PHP_BINARY, "$root/jobs/subscriptions.php"], [['pipe', 'r'], ['pipe', 'w'], ['redirect', 1]], $x); fclose($x[0]); $o = stream_get_contents($x[1]); proc_close($p); return $o; };
    // Moves one institution's billing dates into the past, as if days had gone by.
    $age = static function (int $t, int $d): void {
        run('UPDATE subscriptions SET starts_on = starts_on - INTERVAL ? DAY, trial_ends_on = trial_ends_on - INTERVAL ? DAY, current_period_end = current_period_end - INTERVAL ? DAY, grace_ends_on = grace_ends_on - INTERVAL ? DAY WHERE tenant_id = ?', [$d, $d, $d, $d, $t]);
        run('UPDATE subscription_invoices SET issue_date = issue_date - INTERVAL ? DAY, due_date = due_date - INTERVAL ? DAY, period_start = period_start - INTERVAL ? DAY, period_end = period_end - INTERVAL ? DAY WHERE tenant_id = ?', [$d, $d, $d, $d, $t]);
    };
    $state = static fn(int $t): string => value('SELECT status FROM tenants WHERE id = ?', [$t]) . '/' . value("SELECT status FROM subscriptions WHERE tenant_id = ? AND status <> 'superseded' ORDER BY id DESC LIMIT 1", [$t]);
    $end = static fn(int $t): string => (string) value("SELECT current_period_end FROM subscriptions WHERE tenant_id = ? AND status <> 'superseded' ORDER BY id DESC LIMIT 1", [$t]);
    $day = static fn(string $shift, string $from = 'now'): string => (new DateTimeImmutable($from, new DateTimeZone('Africa/Accra')))->modify($shift)->format('Y-m-d'); $today = gmdate('Y-m-d');

    // ------------------------------------------------------------ Every page opens; permissions hold
    foreach (['dashboard', 'tenants', 'subscriptions', 'billing', 'plans', 'reports', 'tickets', 'support_access', 'announcements', 'admins', 'settings', 'audit_logs', 'security'] as $p) { check("Super Admin opens $p", $sa->get("/super_admin/$p.php")->status === 200 && $sa->has('id="content"')); }
    foreach (['plans', 'billing', 'admins', 'settings', 'reports', 'add_tenant'] as $p) { check("Support role cannot open $p", $help->get("/super_admin/$p.php")->status === 403); }
    check('Support menu hides billing', !$help->get('/super_admin/dashboard.php')->has('billing.php'));
    check('Dashboard warns when the daily job has not run', $sa->get('/super_admin/dashboard.php')->has('daily subscription job'));

    // ------------------------------------------------------------ Plans
    check('No plan is for sale until it is priced', $sa->get('/super_admin/add_tenant.php')->has('Set up a plan first'));
    $pid = static fn(string $code): int => (int) value('SELECT id FROM subscription_plans WHERE code = ?', [$code]);
    $plan = static fn(string $code, array $over = []): array => $over + ['id' => $pid($code), 'name' => ucfirst($code), 'currency' => 'GHS', 'monthly_price' => '1,000.50', 'annual_price' => '10000', 'trial_days' => '14', 'grace_days' => '5', 'limit_branches' => '3', 'limit_users' => '10', 'limit_customers' => '500', 'limit_storage_mb' => '100', 'modules' => ['savings', 'loans'], 'is_active' => '1'];
    $save = static fn(array $d) => $sa->post('/super_admin/plans.php?edit=' . $d['id'], $d);
    $save($plan('starter', ['monthly_price' => ''])); check('A plan without a price cannot be activated', value('SELECT is_active FROM subscription_plans WHERE id = ?', [$pid('starter')]) == 0);
    $save($plan('starter', ['limit_users' => ''])); check('A plan without all limits cannot be activated', value('SELECT is_active FROM subscription_plans WHERE id = ?', [$pid('starter')]) == 0);
    $save($plan('starter')); check('A complete plan is activated with an exact price', value('SELECT CONCAT(is_active, monthly_price) FROM subscription_plans WHERE id = ?', [$pid('starter')]) === '11000.5000');
    $save($plan('business', ['monthly_price' => '3000', 'annual_price' => '30000', 'trial_days' => '0', 'unlimited_customers' => '1', 'limit_customers' => '']));
    $save($plan('professional', ['limit_branches' => '1', 'limit_users' => '1', 'trial_days' => '0']));
    check('Billing role cannot edit plans', $bill->raw('/super_admin/plans.php', ['csrf' => (preg_match('/name="csrf" value="([a-f0-9]+)"/', $bill->get('/super_admin/dashboard.php')->body, $m) ? $m[1] : '')] + $plan('starter'))->status === 403);

    // ------------------------------------------------------------ Settings and onboarding
    $set = ['billing_company_name' => 'KUDIX Test', 'billing_tax_name' => 'VAT', 'billing_tax_rate' => '15', 'invoice_lead_days' => '7', 'default_currency' => 'GHS', 'default_timezone' => 'Africa/Accra', 'default_date_format' => 'd/m/Y', 'maintenance_mode' => '0', 'reminder_emails' => '1', 'platform_two_factor' => '0'];
    $sa->post('/super_admin/settings.php', ['billing_tax_rate' => '150'] + $set); check('Invalid tax rate is refused', value("SELECT COUNT(*) FROM platform_settings WHERE setting_key = 'billing_tax_rate'") == 0);
    $sa->post('/super_admin/settings.php', $set); check('Settings are saved', value("SELECT setting_value FROM platform_settings WHERE setting_key = 'billing_tax_rate'") === '15');
    $new = static fn(string $code, string $plan, array $over = []): array => $over + ['name' => "Institution $code", 'email' => strtolower($code) . '@example.invalid', 'phone' => $code === 'ONE' ? '024 412 3456' : '024 412 3457', 'admin_name' => 'Efua Test', 'admin_username' => 'Efua.Admin', 'admin_email' => 'efua@example.invalid', 'plan_id' => $pid($plan), 'billing_cycle' => 'monthly'];
    $sa->post('/super_admin/add_tenant.php', $new('ONE', 'starter', ['phone' => '12345'])); check('Invalid Ghana phone is refused and nothing is saved', $sa->has('valid institution phone') && value('SELECT COUNT(*) FROM tenants') == 0);
    $sa->post('/super_admin/add_tenant.php', $new('ONE', 'starter')); check('Institution is created', preg_match('/^tenant_profile\.php\?id=(\d+)$/', $sa->place, $m) === 1, $sa->body); $a = (int) ($m[1] ?? 0);
    $sa->get("/super_admin/tenant_profile.php?id=$a"); preg_match('~class="k-copy">([^<]+)<~', $sa->body, $m); $invite = str_replace($url, '', $m[1] ?? '');
    check('Invitation is shown once', $invite !== '' && !$sa->get("/super_admin/tenant_profile.php?id=$a")->has('k-copy'));
    check('Phone is stored in international form', value('SELECT phone FROM tenants WHERE id = ?', [$a]) === '+233244123456');
    check('Starter setup is complete', value('SELECT CONCAT_WS(",", (SELECT COUNT(*) FROM branches WHERE tenant_id = t.id), (SELECT COUNT(*) FROM roles WHERE tenant_id = t.id) - (SELECT COUNT(*) FROM role_templates), (SELECT COUNT(*) FROM role_permissions WHERE tenant_id = t.id) - (SELECT COUNT(*) FROM role_template_permissions), (SELECT COUNT(*) FROM gl_accounts WHERE tenant_id = t.id) - (SELECT COUNT(*) FROM gl_account_templates), (SELECT COUNT(*) FROM gl_mappings WHERE tenant_id = t.id) - (SELECT COUNT(*) FROM gl_mapping_keys), (SELECT COUNT(*) FROM gl_accounts WHERE tenant_id = t.id AND parent_id IS NULL)) FROM tenants t WHERE id = ?', [$a]) === '1,0,0,0,1,5');
    check('Trial lasts 14 days including today', $state($a) === 'trial/trial' && $end($a) === $day('+13 days'));
    $sa->post('/super_admin/add_tenant.php', $new('one', 'starter')); check('The same email address for a second institution is refused', $sa->has('already uses that email address') && value('SELECT COUNT(*) FROM tenants') == 1); $sa->post('/super_admin/add_tenant.php', $new('TWO', 'starter', ['phone' => '0244123456'])); check('And the same phone number', $sa->has('already uses that phone number') && value('SELECT COUNT(*) FROM tenants') == 1); check('The form asks for no code', !$sa->get('/super_admin/add_tenant.php')->has('name="code"')); run("INSERT INTO payment_providers (code, name, category, is_active) VALUES ('old_ussd', 'Old USSD gateway', 'ussd', 0)"); check('Providers opens, also with an entry of a kind no longer used', $sa->get('/super_admin/providers.php')->status === 200 && $sa->has('MTN Mobile Money') && !$sa->has('Old USSD gateway')); $pp = (int) value("SELECT id FROM payment_providers WHERE code = 'paystack'"); $was = (int) value('SELECT is_active FROM payment_providers WHERE id = ?', [$pp]); $sa->post('/super_admin/providers.php', ['do' => $was ? 'off' : 'on', 'row' => $pp, 'kudix_password' => $strong]); check('A provider can be offered or stopped', (int) value('SELECT is_active FROM payment_providers WHERE id = ?', [$pp]) === 1 - $was, $sa->body);
    $ta = new Browser($url); $ta->post($invite, ['token' => substr($invite, -64), 'password' => $strong, 'repeat' => $strong]);
    $ta->post('/tenant/login.php', ['step' => 'password', 'code' => '100', 'username' => 'efua.admin', 'password' => $strong]); check('New administrator activates the account and signs in', $ta->place === 'dashboard.php');
    foreach (['dashboard', 'subscription', 'support', 'audit_logs', 'security'] as $p) { check("Administrator opens $p", $ta->get("/tenant/$p.php")->status === 200 && $ta->has('id="content"')); }
    $sa->post("/super_admin/tenant_profile.php?id=$a", ['action' => 'invite', 'user_id' => value('SELECT id FROM users WHERE tenant_id = ?', [$a])]); check('KUDIX cannot issue a link for an activated administrator', !$sa->get("/super_admin/tenant_profile.php?id=$a")->has('k-copy'));

    // ------------------------------------------------------------ Period dates (the function is taken from the page itself)
    preg_match('/^function period_end\(.*?^}/ms', (string) file_get_contents("$root/super_admin/invoice.php"), $m); eval($m[0]);
    foreach ([['2027-03-01', 'monthly', '2027-03-31'], ['2027-01-31', 'monthly', '2027-02-27'], ['2027-12-15', 'monthly', '2028-01-14'], ['2028-02-29', 'annual', '2029-02-27'], ['2027-01-01', 'annual', '2027-12-31']] as [$from, $cycle, $to]) { check("A $cycle period from $from ends $to", period_end($from, $cycle) === $to); }

    // ------------------------------------------------------------ Trial to paid
    $job(); check('No invoice long before the trial ends', value('SELECT COUNT(*) FROM subscription_invoices WHERE tenant_id = ?', [$a]) == 0);
    check('No reminder while the trial has long to run', !$ta->get('/tenant/dashboard.php')->has('free trial ends'));
    $age($a, 8); $job(); check('Administrator is reminded before the trial ends', $ta->get('/tenant/dashboard.php')->has('Your free trial ends on ' . (new DateTimeImmutable($end($a)))->format('d/m/Y'))); $i1 = $db->query("SELECT * FROM subscription_invoices WHERE tenant_id = $a")->fetchAll();
    check('One invoice is issued before the trial ends', count($i1) === 1 && $i1[0]['period_start'] === $day('+1 day', $end($a)) && $i1[0]['due_date'] === $i1[0]['period_start']); $i1 = $i1[0];
    check('Tax is rounded correctly: 1000.50 + 15% = 1150.58', $i1['subtotal'] === '1000.5000' && $i1['tax_amount'] === '150.0800' && $i1['total_amount'] === '1150.5800');
    $job(); check('Running the job again changes nothing', value('SELECT COUNT(*) FROM subscription_invoices WHERE tenant_id = ?', [$a]) == 1);
    $pay = static function (Browser $b, int $inv, string $amount, string $ref, ?string $key = null) use ($today): Browser { return $b->post("/super_admin/invoice.php?id=$inv", ['action' => 'pay', 'key' => $key ?? bin2hex(random_bytes(16)), 'amount' => $amount, 'paid_on' => $today, 'method' => 'bank_transfer', 'external' => $ref]); };
    check('Support role cannot open an invoice', $help->get("/super_admin/invoice.php?id={$i1['id']}")->status === 403);
    $pay($bill, (int) $i1['id'], '1150.59', 'BANK-0'); check('Overpayment is refused', value('SELECT COUNT(*) FROM subscription_payments') == 0);
    $key = bin2hex(random_bytes(16)); $pay($bill, (int) $i1['id'], '150.58', 'BANK-1', $key); $pay($bill, (int) $i1['id'], '150.58', 'BANK-1', $key);
    check('Sending the same payment form twice records it once', value('SELECT COUNT(*) FROM subscription_payments') == 1 && value('SELECT CONCAT(status, paid_amount) FROM subscription_invoices WHERE id = ?', [$i1['id']]) === 'part_paid150.5800');
    $pay($bill, (int) $i1['id'], '100', 'BANK-1'); check('Reusing a bank reference is refused', value('SELECT COUNT(*) FROM subscription_payments') == 1);
    check('Part payment does not extend access', $state($a) === 'trial/trial');
    $trialEnd = $end($a); $pay($bill, (int) $i1['id'], '1,000.00', 'BANK-2');
    check('Full payment activates and extends one month', $state($a) === 'active/active' && $end($a) === $i1['period_end'] && value('SELECT status FROM subscription_invoices WHERE id = ?', [$i1['id']]) === 'paid');

    // ------------------------------------------------------------ Reversal
    $p2 = (int) value("SELECT id FROM subscription_payments WHERE provider_reference = 'BANK-2'"); $rev = ['action' => 'reverse', 'payment_id' => $p2, 'reason' => 'Cheque returned'];
    $bill->post("/super_admin/invoice.php?id={$i1['id']}", $rev);
    check('Reversal restores the balance and the earlier period', $end($a) === $trialEnd && $state($a) === 'trial/trial' && value('SELECT paid_amount FROM subscription_invoices WHERE id = ?', [$i1['id']]) === '150.5800');
    $bill->post("/super_admin/invoice.php?id={$i1['id']}", $rev); check('A payment is reversed only once and stays on record', value('SELECT COUNT(*) FROM subscription_payments WHERE reversal_of_id = ?', [$p2]) == 1 && value('SELECT amount FROM subscription_payments WHERE id = ?', [$p2]) === '1000.0000');
    $pay($bill, (int) $i1['id'], '1000', 'BANK-3'); check('Paying again restores access', $state($a) === 'active/active'); check('No reminder after payment', !$ta->get('/tenant/dashboard.php')->has('View subscription'));

    // ------------------------------------------------------------ Grace, read-only, recovery
    $left = (int) (new DateTimeImmutable($today))->diff(new DateTimeImmutable($end($a)))->days;
    $age($a, $left - 3); $job(); $i2 = (int) value("SELECT id FROM subscription_invoices WHERE tenant_id = ? AND status = 'issued'", [$a]); check('Renewal invoice follows on', $i2 > 0 && value('SELECT period_start FROM subscription_invoices WHERE id = ?', [$i2]) === $day('+1 day', $end($a)));
    $age($a, 5); $job(); check('Unpaid renewal moves to grace', $state($a) === 'grace/grace' && value('SELECT status FROM subscription_invoices WHERE id = ?', [$i2]) === 'overdue');
    check('Grace notice shows the last day of full access', $ta->get('/tenant/dashboard.php')->has('Access becomes read-only after ' . (new DateTimeImmutable((string) value("SELECT grace_ends_on FROM subscriptions WHERE tenant_id = ? AND status = 'grace'", [$a])))->format('d/m/Y')) && !$ta->has('ends on'));
    check('Grace keeps full access', $ta->get('/tenant/dashboard.php')->status === 200 && !$ta->has('read-only mode'));
    $age($a, 4); $job(); check('After grace the institution is read-only', $state($a) === 'read_only/expired');
    check('Staff can still sign in and see the notice', $ta->get('/tenant/dashboard.php')->status === 200 && $ta->has('read-only mode'));
    check('Nothing was deleted', value('SELECT COUNT(*) FROM gl_accounts WHERE tenant_id = ?', [$a]) > 0);
    $sa->post("/super_admin/subscriptions.php?tenant=$a", ['tenant_id' => $a, 'action' => 'invoice']); $i3 = $db->query("SELECT * FROM subscription_invoices WHERE tenant_id = $a ORDER BY id DESC LIMIT 1")->fetch();
    check('Renewal starts a new period today and cancels the old invoice', $i3['period_start'] === $today && value('SELECT status FROM subscription_invoices WHERE id = ?', [$i2]) === 'void');
    $pay($sa, (int) $i3['id'], '1150.58', 'BANK-4'); check('Payment ends read-only', $state($a) === 'active/active' && $end($a) === $i3['period_end']);

    // ------------------------------------------------------------ Plan change, limits, cancellation
    add('users', ['tenant_id' => $a, 'username' => 'second', 'full_name' => 'Second Person']); $chg = static fn(string $p, string $cy = 'monthly') => $sa->post("/super_admin/subscriptions.php?tenant=$a", ['tenant_id' => $a, 'action' => 'change', 'plan_id' => $pid($p), 'billing_cycle' => $cy]);
    $chg('professional'); check('Downgrade below current usage is refused', $sa->get("/super_admin/subscriptions.php?tenant=$a")->has('Staff accounts (2 in use, limit 1)'));
    $e0 = $end($a); $chg('business', 'annual'); check('Upgrade keeps the paid period and one current subscription', $end($a) === $e0 && value("SELECT COUNT(*) FROM subscriptions WHERE tenant_id = ? AND status IN ('trial','active','grace')", [$a]) == 1);
    $sa->post("/super_admin/subscriptions.php?tenant=$a", ['tenant_id' => $a, 'action' => 'invoice']); check('Next invoice uses the new annual price and period', value('SELECT CONCAT(subtotal, "|", period_end) FROM subscription_invoices WHERE tenant_id = ? ORDER BY id DESC LIMIT 1', [$a]) === '30000.0000|' . $day('-1 day', (new DateTimeImmutable($day('+1 day', $e0)))->modify('+1 year')->format('Y-m-d')));
    $sa->post("/super_admin/subscriptions.php?tenant=$a", ['tenant_id' => $a, 'action' => 'cancel', 'reason' => 'Closing down']); check('Cancelling voids the unpaid invoice and keeps access', $state($a) === 'active/active' && value("SELECT COUNT(*) FROM subscription_invoices WHERE tenant_id = ? AND status IN ('issued','overdue','part_paid')", [$a]) == 0);
    $age($a, 40); $job(); check('A cancelled subscription ends without grace', $state($a) === 'read_only/cancelled');
    $sa->post('/super_admin/add_tenant.php', $new('TWO', 'business', ['billing_cycle' => 'annual'])); preg_match('/id=(\d+)$/', $sa->place, $m); $b = (int) ($m[1] ?? 0);
    check('A plan without a trial is invoiced today', value('SELECT COUNT(*) FROM subscription_invoices WHERE tenant_id = ? AND period_start = ? AND total_amount = 34500', [$b, $today]) == 1);
    check('Invoice numbers are unique and in sequence', value('SELECT COUNT(DISTINCT invoice_number) = COUNT(*) AND MAX(CAST(RIGHT(invoice_number,6) AS UNSIGNED)) = COUNT(*) FROM subscription_invoices') == 1);

    // ------------------------------------------------------------ Institution status
    $move = static fn(string $do, array $x = []) => $sa->post("/super_admin/tenant_profile.php?id=$a", ['action' => $do, 'reason' => 'Test reason'] + $x);
    $move('archive', ['confirm_code' => '100']); check('An operating institution cannot be archived directly', value('SELECT status FROM tenants WHERE id = ?', [$a]) === 'read_only');
    $move('suspend'); check('Suspension signs staff out at once', $ta->get('/tenant/dashboard.php')->place === 'login.php' && value('SELECT status FROM tenants WHERE id = ?', [$a]) === 'suspended');
    $job(); check('The daily job does not lift a suspension', value('SELECT status FROM tenants WHERE id = ?', [$a]) === 'suspended');
    $move('archive', ['confirm_code' => 'WRONG']); check('Archiving needs the exact code', value('SELECT status FROM tenants WHERE id = ?', [$a]) === 'suspended');
    $move('archive', ['confirm_code' => 'one']); $move('restore'); $move('reactivate'); check('Archive, restore and reactivate work', $state($a) === 'read_only/cancelled');
    check('Status changes are in both audit logs', value("SELECT COUNT(*) FROM audit_logs WHERE action = 'tenant.suspend' AND target_id = ?", [$a]) == 2);

    // ------------------------------------------------------------ Support access
    $ta->post('/tenant/login.php', ['step' => 'password', 'code' => '100', 'username' => 'efua.admin', 'password' => $strong]);
    $help->post('/super_admin/support_access.php', ['action' => 'request', 'tenant_code' => '100', 'hours' => '1', 'areas' => ['setup'], 'reason' => 'Checking a sign-in problem']); $g = (int) value('SELECT id FROM support_access_grants');
    check('Access does not work before approval', $g > 0 && $help->get("/super_admin/support_view.php?grant=$g")->status === 403);
    $ta->post('/tenant/support.php', ['action' => 'approve', 'grant_id' => $g]); check('Approved access opens the approved area', $help->get("/super_admin/support_view.php?grant=$g")->status === 200 && $help->has('efua.admin'));
    check('It does not open other areas', $help->get("/super_admin/support_view.php?grant=$g&area=audit")->status === 403);
    check('Another staff member cannot use the grant', $sa->get("/super_admin/support_view.php?grant=$g")->status === 403);
    check('Each view is in the institution\'s audit log', value("SELECT COUNT(*) FROM audit_logs WHERE tenant_id = ? AND action = 'support_access.viewed' AND support_grant_id = ?", [$a, $g]) == 2);
    check('The institution sees a notice', $ta->get('/tenant/dashboard.php')->has('approved read-only access'));
    run('UPDATE support_access_grants SET expires_at = UTC_TIMESTAMP() - INTERVAL 1 SECOND WHERE id = ?', [$g]); check('Access stops when time runs out', $help->get("/super_admin/support_view.php?grant=$g")->status === 403);

    // ------------------------------------------------------------ Tickets and announcements
    $ta->post('/tenant/support.php', ['action' => 'open', 'subject' => 'Printer <b>problem</b>', 'category' => 'technical', 'body' => 'The receipt printer does not work.']); preg_match('/id=(\d+)/', $ta->place, $m); $k = (int) ($m[1] ?? 0);
    check('Ticket reaches the support queue, safely escaped', $help->get("/super_admin/tickets.php?id=$k")->has('Printer &lt;b&gt;') && !$help->has('Printer <b>'));
    $help->post("/super_admin/tickets.php?id=$k", ['body' => 'PRIVATE-NOTE', 'is_internal' => '1', 'status' => 'in_progress', 'priority' => 'high']); $help->post("/super_admin/tickets.php?id=$k", ['body' => 'PUBLIC-REPLY', 'status' => 'waiting', 'priority' => 'high']);
    check('Institution sees replies but not private notes', $ta->get("/tenant/support.php?id=$k")->has('PUBLIC-REPLY') && !$ta->has('PRIVATE-NOTE'));
    run("UPDATE users SET password_hash = ?, status = 'active', must_change_password = 0 WHERE tenant_id = ?", [$hash, $b]); $tb = new Browser($url); $tb->post('/tenant/login.php', ['step' => 'password', 'code' => '200', 'username' => 'efua.admin', 'password' => $strong]);
    check('Another institution cannot open the ticket', $tb->get("/tenant/support.php?id=$k")->status === 404);
    $sa->post('/super_admin/announcements.php', ['action' => 'create', 'title' => 'FOR-ONE', 'body' => 'Hello', 'severity' => 'info', 'tenant_code' => '100']); $sa->post('/super_admin/announcements.php', ['action' => 'create', 'title' => 'FOR-ALL', 'body' => 'Hello', 'severity' => 'info']);
    check('Announcements reach the right institutions', $ta->get('/tenant/dashboard.php')->has('FOR-ONE') && $ta->has('FOR-ALL') && !$tb->get('/tenant/dashboard.php')->has('FOR-ONE') && $tb->has('FOR-ALL'));
    check('Institution sees only its own invoices', !$tb->get('/tenant/subscription.php')->has((string) $i1['invoice_number']) && $tb->has('KDX-INV-'));

    // ------------------------------------------------------------ Platform team
    $role = static fn(string $r) => value('SELECT id FROM platform_roles WHERE code = ?', [$r]); $who = static fn(string $m) => value('SELECT id FROM platform_admins WHERE email = ?', [$m]);
    $sa->post('/super_admin/admins.php', ['action' => 'suspend', 'admin_id' => $who('sa@example.invalid'), 'reason' => 'Self test']); check('Nobody can suspend themselves', value('SELECT status FROM platform_admins WHERE id = ?', [$who('sa@example.invalid')]) === 'active');
    $sa->post('/super_admin/admins.php', ['action' => 'create', 'full_name' => 'New Person', 'email' => 'new@example.invalid', 'role_id' => $role('platform_support')]); check('A team member is invited', value("SELECT status FROM platform_admins WHERE email = 'new@example.invalid'") === 'invited' && $sa->get('/super_admin/admins.php')->has('k-copy'));
    // A limited role that can manage people must not be able to create a Super Admin.
    run("INSERT INTO platform_role_permissions (platform_role_id, permission_id) SELECT ?, id FROM permissions WHERE code IN ('platform_admins.view','platform_admins.create','platform_admins.edit','platform_admins.suspend')", [$role('platform_support')]);
    $help->post('/super_admin/admins.php', ['action' => 'create', 'full_name' => 'Sneaky', 'email' => 'sneaky@example.invalid', 'role_id' => $role('super_admin')]); check('Nobody can give more access than they have', value("SELECT COUNT(*) FROM platform_admins WHERE email = 'sneaky@example.invalid'") == 0);
    $help->post('/super_admin/admins.php', ['action' => 'link', 'admin_id' => $who('sa@example.invalid')]); check('Nobody can reset a more powerful account', value("SELECT COUNT(*) FROM auth_tokens WHERE account_type = 'platform_admin' AND account_id = ?", [$who('sa@example.invalid')]) == 0);
    $sa->post('/super_admin/admins.php', ['action' => 'suspend', 'admin_id' => $who('bill@example.invalid'), 'reason' => 'Left KUDIX']); check('Suspending a team member ends their session', $bill->get('/super_admin/dashboard.php')->place === 'login.php');

    // ------------------------------------------------------------ Reports, export, maintenance, integrity
    $sum = $db->query("SELECT SUM(CASE WHEN reversal_of_id IS NULL THEN amount ELSE -amount END) FROM subscription_payments")->fetchColumn(); $sa->post('/super_admin/reports.php?year=' . gmdate('Y'), []); $got = '0'; foreach (explode("\n", $sa->sheet()) as $l) { $r = explode(' | ', $l); if (preg_match('/^\d{4}-\d\d$/', (string) $r[0])) { $got = bcadd($got, $r[3], 4); } }
    check('Revenue report equals the payment records', bccomp($got, $sum, 4) === 0 && bccomp($got, '0', 4) > 0, "$got vs $sum");
    $sa->post('/super_admin/billing.php?status=paid', []); check('Invoice export follows its filter', $sa->has('KDX-INV-') && !$sa->has(',void'));
    check('Every invoice agrees with its payments', value("SELECT COUNT(*) FROM subscription_invoices i WHERE paid_amount <> (SELECT COALESCE(SUM(CASE WHEN reversal_of_id IS NULL THEN amount ELSE -amount END),0) FROM subscription_payments p WHERE p.invoice_id = i.id)") == 0);
    check('Billing never touches banking ledgers', value('SELECT COUNT(*) FROM journal_entries') == 0);
    $sa->post('/super_admin/settings.php', ['maintenance_mode' => '1'] + $set); $n = new Browser($url); $n->post('/tenant/login.php', ['step' => 'password', 'code' => '200', 'username' => 'efua.admin', 'password' => $strong]); check('Maintenance mode pauses institution sign-in', $n->status === 503 && $sa->get('/super_admin/dashboard.php')->status === 200);
    check('Dashboard no longer warns about the job', !$sa->has('daily subscription job'));
    $logs = implode('', array_map('file_get_contents', glob("$dir/logs/*.log"))); check('No server errors were logged', !str_contains($logs, '[error]'), $logs);
} catch (Throwable $x) { check('Test completed', false, $x->getMessage() . ' line ' . $x->getLine()); }
finally { if (is_resource($server)) { proc_terminate($server); proc_close($server); } if ($fail > 0) { echo "Details kept in $dir\n"; } else { remove_tree($dir); } }
echo PHP_EOL . "$pass passed, $fail failed" . PHP_EOL;
exit($fail === 0 ? 0 : 1);

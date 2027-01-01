<?php
/**
 * KUDIX schema test (command line only).
 *
 *   php tests/schema_test.php
 *
 * Connection: KUDIX_TEST_DSN, KUDIX_TEST_USER and KUDIX_TEST_PASS environment variables.
 * All test rows are created in one transaction and rolled back. The script refuses to
 * run on a database that already contains tenants.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$db = new PDO(
    getenv('KUDIX_TEST_DSN') ?: 'mysql:host=127.0.0.1;dbname=kudix;charset=utf8mb4',
    getenv('KUDIX_TEST_USER') ?: 'root',
    getenv('KUDIX_TEST_PASS') ?: '',
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
);
$db->exec("SET time_zone = '+00:00', sql_mode = 'STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'");

$pass = 0; $fail = 0;
function check(string $label, bool $ok, string $detail = ''): void {
    global $pass, $fail;
    $ok ? $pass++ : $fail++;
    echo ($ok ? 'PASS  ' : 'FAIL  ') . $label . ($ok || $detail === '' ? '' : "  [$detail]") . PHP_EOL;
}
function value(string $sql, array $p = []): mixed { global $db; $s = $db->prepare($sql); $s->execute($p); return $s->fetchColumn(); }
function run(string $sql, array $p = []): int { global $db; $s = $db->prepare($sql); $s->execute($p); return $s->rowCount(); }
function add(string $table, array $row): int {
    global $db;
    run("INSERT INTO `$table` (`" . implode('`,`', array_keys($row)) . '`) VALUES (' . implode(',', array_fill(0, count($row), '?')) . ')', array_values($row));
    return (int) $db->lastInsertId();
}
/** The action must fail, and for the expected reason. */
function rejects(string $label, string $reason, callable $action): void {
    try { $action(); check($label, false, 'was accepted'); }
    catch (PDOException $e) { check($label, stripos($e->getMessage(), $reason) !== false, $e->getMessage()); }
}
function accepts(string $label, callable $action): void {
    try { $action(); check($label, true); } catch (PDOException $e) { check($label, false, $e->getMessage()); }
}

echo 'Server: ' . value('SELECT VERSION()') . PHP_EOL;
if ((int) value('SELECT COUNT(*) FROM tenants') > 0) { fwrite(STDERR, "Refusing to run: this database already contains tenants.\n"); exit(2); }

// ---------------------------------------------------------------- Structure
check('Import finished (schema version recorded)', value('SELECT version FROM schema_versions ORDER BY id DESC LIMIT 1') === '1.7.9');
check('144 tables exist', (int) value('SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE()') === 144);
check('All tables use InnoDB', (int) value("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND engine <> 'InnoDB'") === 0);
check('No FLOAT or DOUBLE columns', (int) value("SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND data_type IN ('float','double')") === 0);
check('No cascading foreign keys', (int) value("SELECT COUNT(*) FROM information_schema.referential_constraints WHERE constraint_schema = DATABASE() AND (delete_rule NOT IN ('RESTRICT','NO ACTION') OR update_rule NOT IN ('RESTRICT','NO ACTION'))") === 0);
$loose = $db->query("SELECT CONCAT(k.table_name,'.',k.column_name) AS c FROM information_schema.key_column_usage k
    WHERE k.table_schema = DATABASE() AND k.referenced_table_name IS NOT NULL AND k.referenced_table_name <> 'tenants'
      AND EXISTS (SELECT 1 FROM information_schema.columns a WHERE a.table_schema = DATABASE() AND a.table_name = k.table_name AND a.column_name = 'tenant_id')
      AND EXISTS (SELECT 1 FROM information_schema.columns b WHERE b.table_schema = DATABASE() AND b.table_name = k.referenced_table_name AND b.column_name = 'tenant_id')
      AND NOT EXISTS (SELECT 1 FROM information_schema.key_column_usage t WHERE t.table_schema = DATABASE() AND t.table_name = k.table_name AND t.constraint_name = k.constraint_name AND t.column_name = 'tenant_id')
    ORDER BY 1")->fetchAll(PDO::FETCH_COLUMN);
// These two tables allow an empty tenant_id, so they are deliberate, documented exceptions.
check('Tenant-to-tenant links include tenant_id', $loose === ['audit_logs.support_grant_id', 'webhook_events.integration_id'], implode(', ', $loose));
$unlocked = (int) value("SELECT COUNT(*) FROM information_schema.columns c WHERE c.table_schema = DATABASE() AND c.column_name = 'reversal_reason'
    AND (SELECT COUNT(*) FROM information_schema.triggers t WHERE t.trigger_schema = DATABASE() AND t.event_object_table = c.table_name) <> 3");
// A restricted database user cannot list triggers, so this one check needs an administrator.
if ((int) value('SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE()') === 0) {
    echo 'SKIP  Listing triggers needs an administrator account (trigger behaviour is still tested below)' . PHP_EOL;
} else {
    check('Every posting table has insert, update and delete protection', $unlocked === 0);
}
check('Every role template has permissions', (int) value('SELECT COUNT(*) FROM role_templates r WHERE NOT EXISTS (SELECT 1 FROM role_template_permissions p WHERE p.role_template_id = r.id)') === 0);
check('There are three starting roles', $db->query('SELECT code FROM role_templates ORDER BY code')->fetchAll(PDO::FETCH_COLUMN) === ['accountant', 'cashier', 'general_manager']);
check('The officer template approves nothing but KYC', (int) value("SELECT COUNT(*) FROM role_template_permissions rp JOIN role_templates r ON r.id = rp.role_template_id JOIN permissions p ON p.id = rp.permission_id WHERE r.code = 'cashier' AND p.action IN ('approve','review','write_off','restructure') AND p.code <> 'kyc.review'") === 0);
check('The General Manager template takes deposits and repayments and alone pays guaranteed fund back', value("SELECT GROUP_CONCAT(DISTINCT p.action ORDER BY p.action) FROM role_template_permissions rp JOIN role_templates r ON r.id = rp.role_template_id JOIN permissions p ON p.id = rp.permission_id WHERE r.code = 'general_manager' AND p.action IN ('deposit','withdraw','repay')") === 'deposit,repay,withdraw' && (int) value("SELECT COUNT(*) FROM role_template_permissions rp JOIN role_templates r ON r.id = rp.role_template_id JOIN permissions p ON p.id = rp.permission_id WHERE r.code <> 'general_manager' AND p.code = 'savings_transactions.withdraw'") === 0);
check('Every mapping key has a default account of the right type', (int) value('SELECT COUNT(*) FROM gl_mapping_keys k LEFT JOIN gl_account_templates a ON a.id = k.default_template_id WHERE a.id IS NULL OR a.account_type <> k.expected_type OR a.is_header = 1') === 0);
check('No accounts or customers are shipped', (int) value('SELECT (SELECT COUNT(*) FROM platform_admins) + (SELECT COUNT(*) FROM users) + (SELECT COUNT(*) FROM customers)') === 0);

// ---------------------------------------------------------------- Fixtures
$db->beginTransaction();
try {
    $today = '2026-01-15'; $t = [];
    foreach (['A', 'B'] as $x) {
        $id = add('tenants', ['code' => "TEST$x", 'name' => "Test $x", 'email' => 'test@example.invalid', 'phone' => '0', 'country_code' => 'GH']);
        $f = ['tenant_id' => $id];
        add('tenant_settings', $f + ['currency' => 'GHS', 'timezone' => 'Africa/Accra', 'locale' => 'en-GH', 'date_format' => 'd/m/Y', 'business_date' => $today]);
        $b1 = add('branches', $f + ['code' => 'HQ', 'name' => 'Head office']);
        $b2 = add('branches', $f + ['code' => 'B2', 'name' => 'Second']);
        $u1 = add('users', $f + ['username' => 'maker', 'full_name' => 'Maker']);
        $u2 = add('users', $f + ['username' => 'checker', 'full_name' => 'Checker']);
        $cash = add('gl_accounts', $f + ['code' => '1120', 'name' => 'Till', 'account_type' => 'asset', 'normal_side' => 'debit']);
        $dep = add('gl_accounts', $f + ['code' => '2110', 'name' => 'Savings', 'account_type' => 'liability', 'normal_side' => 'credit']);
        $head = add('gl_accounts', $f + ['code' => '1000', 'name' => 'Assets', 'account_type' => 'asset', 'normal_side' => 'debit', 'is_header' => 1]);
        $per = add('financial_periods', $f + ['name' => 'Jan', 'start_date' => '2026-01-01', 'end_date' => '2026-01-31']);
        $cust = add('customers', $f + ['branch_id' => $b1, 'customer_number' => 'C1', 'display_name' => 'Test', 'joined_on' => $today]);
        $prod = add('savings_products', $f + ['code' => 'ORD', 'name' => 'Ordinary', 'currency' => 'GHS']);
        $acc = add('savings_accounts', $f + ['branch_id' => $b1, 'account_number' => 'S1', 'customer_id' => $cust, 'savings_product_id' => $prod, 'account_name' => 'Test', 'currency' => 'GHS', 'opened_on' => $today]);
        $t[$x] = compact('id', 'b1', 'b2', 'u1', 'u2', 'cash', 'dep', 'head', 'per', 'cust', 'prod', 'acc');
    }
    $a = $t['A']; $b = $t['B']; $T = ['tenant_id' => $a['id']]; $n = 0;
    $journal = function (array $lines, array $extra = []) use ($a, $T, $today, &$n): int {
        $n++;
        $j = add('journal_entries', array_merge($T, ['branch_id' => $a['b1'], 'reference' => "J$n", 'entry_date' => $today, 'period_id' => $a['per'], 'source_type' => 'test', 'description' => 'Test', 'currency' => 'GHS', 'created_by' => $a['u1']], $extra));
        foreach ($lines as $i => [$account, $debit, $credit, $branch]) {
            add('journal_lines', $T + ['branch_id' => $branch ?? $a['b1'], 'journal_entry_id' => $j, 'line_no' => $i + 1, 'gl_account_id' => $account, 'debit' => $debit, 'credit' => $credit]);
        }
        return $j;
    };
    $post = fn(int $j) => run("UPDATE journal_entries SET status = 'posted' WHERE id = ?", [$j]);
    $good = [[$a['cash'], '100.00', '0', null], [$a['dep'], '0', '100.00', null]];
    $swap = [[$a['cash'], '0', '100.00', null], [$a['dep'], '100.00', '0', null]];
    $txn = fn(string $ref, ?int $j, array $extra = []) => add('savings_transactions', array_merge($T, ['branch_id' => $a['b1'], 'reference' => $ref, 'txn_date' => $today, 'currency' => 'GHS', 'amount' => '100.00', 'savings_account_id' => $a['acc'], 'direction' => 'credit', 'txn_type' => 'deposit', 'journal_entry_id' => $j, 'status' => 'processing'], $extra));

    // ------------------------------------------------------------ Tenant isolation
    rejects('Account for another tenant\'s customer', 'foreign key', fn() => add('savings_accounts', $T + ['branch_id' => $a['b1'], 'account_number' => 'X', 'customer_id' => $b['cust'], 'savings_product_id' => $a['prod'], 'account_name' => 'X', 'currency' => 'GHS', 'opened_on' => $today]));
    rejects('Customer in another tenant\'s branch', 'foreign key', fn() => add('customers', $T + ['branch_id' => $b['b1'], 'customer_number' => 'X', 'display_name' => 'X', 'joined_on' => $today]));
    rejects('Moving a customer to another tenant', 'foreign key', fn() => run('UPDATE customers SET tenant_id = ? WHERE id = ?', [$b['id'], $a['cust']]));
    rejects('Journal line using another tenant\'s account', 'KUDIX', fn() => $journal([[$b['cash'], '1', '0', null]]));
    accepts('Two tenants can use the same customer number', fn() => value('SELECT 1 FROM customers WHERE customer_number = ? LIMIT 1', ['C1']));
    rejects('Duplicate customer number within a tenant', 'duplicate', fn() => add('customers', $T + ['branch_id' => $a['b1'], 'customer_number' => 'C1', 'display_name' => 'X', 'joined_on' => $today]));

    // ------------------------------------------------------------ Journals
    rejects('Journal created directly as posted', 'created unposted', fn() => $journal([], ['status' => 'posted']));
    rejects('Unbalanced journal', 'not balanced', fn() => $post($journal([[$a['cash'], '100.00', '0', null], [$a['dep'], '0', '99.99', null]])));
    rejects('Journal without lines', 'not balanced', fn() => $post($journal([])));
    rejects('Journal balanced overall but not per branch', 'within each branch', fn() => $post($journal([[$a['cash'], '100', '0', $a['b1']], [$a['dep'], '0', '100', $a['b2']]])));
    rejects('Line with both debit and credit', 'constraint', fn() => $journal([[$a['cash'], '5', '5', null]]));
    rejects('Negative line', 'constraint', fn() => $journal([[$a['cash'], '-5', '0', null]]));
    rejects('Posting to a header account', 'header account', fn() => $journal([[$a['head'], '5', '0', null]]));
    rejects('Date outside the period', 'outside its financial period', fn() => $post($journal($good, ['entry_date' => '2026-02-01'])));
    rejects('Manual journal without an approver', 'maker and an approver', fn() => $post($journal($good, ['entry_type' => 'manual'])));
    rejects('Manual journal approved by its maker', 'maker cannot approve', fn() => $post($journal($good, ['entry_type' => 'manual', 'approved_by' => $a['u1']])));
    accepts('Manual journal approved by a second person', fn() => $post($journal($good, ['entry_type' => 'manual', 'approved_by' => $a['u2']])));
    $j1 = $journal($good);
    accepts('Balanced journal posts', fn() => $post($j1));
    check('Totals are calculated by the database', value('SELECT total_debit FROM journal_entries WHERE id = ?', [$j1]) === '100.0000');
    rejects('Changing a posted journal', 'cannot be changed', fn() => run("UPDATE journal_entries SET description = 'x' WHERE id = ?", [$j1]));
    rejects('Returning a posted journal to draft', 'cannot be changed', fn() => run("UPDATE journal_entries SET status = 'draft' WHERE id = ?", [$j1]));
    rejects('Deleting a posted journal', 'cannot be deleted', fn() => run('DELETE FROM journal_entries WHERE id = ?', [$j1]));
    rejects('Changing a posted line', 'KUDIX', fn() => run('UPDATE journal_lines SET debit = 1 WHERE journal_entry_id = ?', [$j1]));
    rejects('Deleting a posted line', 'cannot be deleted', fn() => run('DELETE FROM journal_lines WHERE journal_entry_id = ?', [$j1]));
    rejects('Adding a line to a posted journal', 'draft journal', fn() => add('journal_lines', $T + ['branch_id' => $a['b1'], 'journal_entry_id' => $j1, 'line_no' => 9, 'gl_account_id' => $a['cash'], 'debit' => '1', 'credit' => '0']));
    rejects('Changing the type of a used ledger account', 'cannot be changed', fn() => run("UPDATE gl_accounts SET account_type = 'income' WHERE id = ?", [$a['cash']]));

    // ------------------------------------------------------------ Transactions and reversal
    rejects('Posted transaction without a journal', 'KUDIX', fn() => $txn('T0', null, ['status' => 'posted']));
    rejects('Posted transaction with an unposted journal', 'needs a posted journal', fn() => $txn('T0', $journal($good), ['status' => 'posted']));
    $t1 = $txn('T1', $j1);
    accepts('Transaction posts with its journal', fn() => run("UPDATE savings_transactions SET status = 'posted' WHERE id = ?", [$t1]));
    rejects('Changing a posted amount', 'cannot be changed', fn() => run('UPDATE savings_transactions SET amount = 1 WHERE id = ?', [$t1]));
    rejects('Changing only letter case in a posted note', 'cannot be changed', fn() => run("UPDATE savings_transactions SET reference = 't1' WHERE id = ?", [$t1]));
    rejects('Deleting a posted transaction', 'cannot be deleted', fn() => run('DELETE FROM savings_transactions WHERE id = ?', [$t1]));
    rejects('Marking as reversed without a counter-entry', 'posted reversal', fn() => run("UPDATE savings_transactions SET status = 'reversed' WHERE id = ?", [$t1]));
    rejects('Duplicate transaction reference', 'duplicate', fn() => $txn('T1', $j1));
    rejects('Zero amount', 'constraint', fn() => $txn('T9', $j1, ['amount' => '0']));
    $rev = ['entry_type' => 'reversal', 'reversal_of_id' => $j1];
    rejects('Reversal without a reason', 'constraint', fn() => $journal($swap, $rev));
    $rev['reversal_reason'] = 'Wrong account';
    $jr = $journal($swap, $rev);
    accepts('Mirrored reversal journal posts', fn() => $post($jr));
    rejects('Second reversal of the same journal', 'duplicate', fn() => $journal($swap, $rev));
    $j2 = $journal($good); $post($j2);
    rejects('Reversal that does not mirror the original', 'mirror', fn() => $post($journal($good, ['reversal_of_id' => $j2] + $rev)));
    rejects('Transaction reversal with a different amount', 'does not match', fn() => $txn('T2', $jr, ['status' => 'posted', 'amount' => '50', 'direction' => 'debit', 'reversal_of_id' => $t1, 'reversal_reason' => 'x']));
    accepts('Transaction reversal posts', fn() => $txn('T3', $jr, ['status' => 'posted', 'direction' => 'debit', 'reversal_of_id' => $t1, 'reversal_reason' => 'Wrong account']));
    accepts('Original is then marked reversed', fn() => run("UPDATE savings_transactions SET status = 'reversed' WHERE id = ?", [$t1]));
    check('Original amount is preserved', value('SELECT amount FROM savings_transactions WHERE id = ?', [$t1]) === '100.0000');
    check('Trial balance is zero', bccomp((string) value("SELECT SUM(l.debit) - SUM(l.credit) FROM journal_lines l JOIN journal_entries e ON e.id = l.journal_entry_id WHERE e.status = 'posted'"), '0', 4) === 0);

    // ------------------------------------------------------------ Balances and duplicates
    rejects('Overdrawing a savings account', 'constraint', fn() => run('UPDATE savings_accounts SET ledger_balance = -0.01 WHERE id = ?', [$a['acc']]));
    $key = $T + ['action_code' => 'deposit', 'idem_key' => 'k1', 'request_hash' => str_repeat('a', 64), 'actor_type' => 'user'];
    add('idempotency_keys', $key);
    rejects('Repeated idempotency key', 'duplicate', fn() => add('idempotency_keys', $key));
    $prov = (int) value("SELECT id FROM payment_providers WHERE code = 'mtn_momo'");
    $int = add('tenant_integrations', $T + ['provider_id' => $prov, 'label' => 'Main']);
    $pay = $T + ['branch_id' => $a['b1'], 'integration_id' => $int, 'provider_reference' => 'P1', 'direction' => 'collection', 'purpose' => 'savings_deposit', 'currency' => 'GHS', 'amount' => '10'];
    add('payment_transactions', $pay + ['reference' => 'PT1']);
    rejects('Repeated provider reference', 'duplicate', fn() => add('payment_transactions', $pay + ['reference' => 'PT2']));
    $hook = ['provider_id' => $prov, 'integration_id' => $int, 'tenant_id' => $a['id'], 'event_key' => 'E1', 'payload' => '{}'];
    add('webhook_events', $hook + ['signature_valid' => 0]);
    accepts('Forged webhook cannot block the genuine one', fn() => add('webhook_events', $hook + ['signature_valid' => 1]));
    rejects('Repeated genuine webhook', 'duplicate', fn() => add('webhook_events', $hook + ['signature_valid' => 1]));
    $accrual = $T + ['savings_account_id' => $a['acc'], 'accrual_date' => $today, 'amount' => '0.0123456789'];
    $ac = add('savings_interest_accruals', $accrual);
    check('Accrual keeps ten decimal places', value('SELECT amount FROM savings_interest_accruals WHERE id = ?', [$ac]) === '0.0123456789');
    rejects('Second accrual for the same day', 'duplicate', fn() => add('savings_interest_accruals', $accrual));

    // ------------------------------------------------------------ Maker-checker
    $req = fn(string $no) => add('approval_requests', $T + ['branch_id' => $a['b1'], 'request_number' => $no, 'action_code' => 'withdraw', 'subject_type' => 'savings', 'amount' => '500', 'summary' => 'Test', 'requested_by' => $a['u1']]);
    $r1 = $req('R1');
    rejects('Maker approving their own request', 'maker cannot approve', fn() => add('approval_decisions', $T + ['request_id' => $r1, 'decision' => 'approved', 'decided_by' => $a['u1']]));
    rejects('Claiming an exception the tenant has not allowed', 'maker cannot approve', fn() => add('approval_decisions', $T + ['request_id' => $r1, 'decision' => 'approved', 'decided_by' => $a['u1'], 'is_self_exception' => 1]));
    accepts('Second person approves', fn() => add('approval_decisions', $T + ['request_id' => $r1, 'decision' => 'approved', 'decided_by' => $a['u2']]));
    rejects('Changing an approval decision', 'append-only', fn() => run("UPDATE approval_decisions SET decision = 'rejected' WHERE request_id = ?", [$r1]));
    run('UPDATE tenant_settings SET allow_self_approval = 1, self_approval_max = 400 WHERE tenant_id = ?', [$a['id']]);
    $r2 = $req('R2');
    rejects('Self-approval above the allowed amount', 'maker cannot approve', fn() => add('approval_decisions', $T + ['request_id' => $r2, 'decision' => 'approved', 'decided_by' => $a['u1'], 'is_self_exception' => 1]));
    run('UPDATE tenant_settings SET self_approval_max = 500 WHERE tenant_id = ?', [$a['id']]);
    accepts('Self-approval within the allowed amount', fn() => add('approval_decisions', $T + ['request_id' => $r2, 'decision' => 'approved', 'decided_by' => $a['u1'], 'is_self_exception' => 1]));

    // ------------------------------------------------------------ Tills
    $ca = add('cash_accounts', $T + ['branch_id' => $a['b1'], 'code' => 'T1', 'name' => 'Till 1', 'gl_account_id' => $a['cash'], 'currency' => 'GHS']);
    $te = add('tellers', $T + ['branch_id' => $a['b1'], 'user_id' => $a['u1'], 'cash_account_id' => $ca, 'teller_code' => 'T1']);
    $sess = fn(string $no) => add('teller_sessions', $T + ['branch_id' => $a['b1'], 'teller_id' => $te, 'session_number' => $no, 'business_date' => $today, 'opening_balance' => '100', 'total_in' => '50', 'opened_at' => "$today 08:00:00"]);
    $s1 = $sess('S1');
    rejects('Second open session for one teller', 'duplicate', fn() => $sess('S2'));
    $close = fn() => run("UPDATE teller_sessions SET expected_closing = 150, counted_closing = 145, difference = -5, closed_by = ?, status = 'closed' WHERE id = ?", [$a['u1'], $s1]);
    rejects('Closing with an unexplained shortage', 'authorised exception', $close);
    add('teller_exceptions', $T + ['teller_session_id' => $s1, 'exception_type' => 'shortage', 'amount' => '5', 'explanation' => 'Test', 'authorised_by' => $a['u2']]);
    accepts('Closing with an authorised exception', $close);
    rejects('Changing a closed session', 'cannot be changed', fn() => run('UPDATE teller_sessions SET total_in = 0 WHERE id = ?', [$s1]));
    accepts('New session after closing', fn() => $sess('S3'));

    // ------------------------------------------------------------ Periods, audit, plans
    rejects('Overlapping financial period', 'overlap', fn() => add('financial_periods', $T + ['name' => 'X', 'start_date' => '2026-01-20', 'end_date' => '2026-02-20']));
    $late = $journal($good);
    run("UPDATE financial_periods SET status = 'closed' WHERE id = ?", [$a['per']]);
    rejects('Posting into a closed period', 'period is not open', fn() => $post($late));
    $log = add('audit_logs', $T + ['actor_type' => 'system', 'action' => 'test']);
    rejects('Changing an audit event', 'append-only', fn() => run("UPDATE audit_logs SET action = 'x' WHERE id = ?", [$log]));
    rejects('Deleting an audit event', 'append-only', fn() => run('DELETE FROM audit_logs WHERE id = ?', [$log]));
    rejects('Activating a plan without prices', 'constraint', fn() => run("UPDATE subscription_plans SET is_active = 1 WHERE code = 'starter'"));
    rejects('Deleting a tenant that has records', 'foreign key', fn() => run('DELETE FROM tenants WHERE id = ?', [$a['id']]));
} catch (Throwable $e) {
    check('Test setup', false, $e->getMessage() . ' at line ' . $e->getLine());
} finally {
    if ($db->inTransaction()) { $db->rollBack(); }
}
check('All test rows were rolled back', (int) value('SELECT COUNT(*) FROM tenants') === 0);
echo PHP_EOL . "$pass passed, $fail failed" . PHP_EOL;
exit($fail === 0 ? 0 : 1);

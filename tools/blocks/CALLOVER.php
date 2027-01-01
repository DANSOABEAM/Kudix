// The call over report. Officers receive cash and enter it: guaranteed fund, loan repayments, and processing and application fees. The accountant counts the cash of every officer against these entries and confirms it.
// When cash is really missing, only the General Manager accepts the shortage, with a written reason.
// A loan paid from the guaranteed fund of the customer is not on the report: no cash is handed in for it. It stands in the reconciliation of the customer.
// An entry can be taken back until the day is closed, also when the till is closed or its cash is already in the vault; the cash then leaves the vault again and the confirmed cash goes down.
// An entry taken back on the same day counts for nothing. Taken back on a later day, it still counts on its own day and is subtracted on the later one. The lists never show an entry that was taken back.

/** SQL for the entries of one day, one row for each receipt. 'sign' is 1 (counts), 0 (cancelled the same day) or -1 (an older entry taken back on this day). 'by_id' is the officer who took the money. */
function call_over_rows(int $t, string $scope, string $date): array
{
    $me = (int) $GLOBALS['kudixAccount']['id']; $see = static function (string $x) use ($scope, $me): array { [$w, $p] = branch_filter($scope === 'own' ? 'branch' : $scope, "$x.branch_id"); return ["($w OR $x.created_by = ?)", [...$p, $me]]; }; [$w1, $p1] = $see('x'); [$w2, $p2] = $see('r'); [$w3, $p3] = $see('f');
    $sql = "SELECT 'gf' AS type, x.id, x.reference, COALESCE(x.transfer_group, x.reference) AS receipt, x.posted_at, x.amount, 'cash' AS method, x.status, x.created_by AS by_id, a.customer_id, a.account_number, IF(x.status = 'posted' OR v.txn_date > x.txn_date, 1, 0) AS sign, v.reference AS undone_by, v.reversal_reason AS reason, v.txn_date AS undone_on, v.posted_at AS undone_at, x.txn_date AS taken_on
            FROM savings_transactions x JOIN savings_accounts a ON a.tenant_id = x.tenant_id AND a.id = x.savings_account_id LEFT JOIN savings_transactions v ON v.tenant_id = x.tenant_id AND v.reversal_of_id = x.id
            WHERE x.tenant_id = ? AND x.txn_date = ? AND x.txn_type = 'deposit' AND x.teller_session_id IS NOT NULL AND x.status IN ('posted','reversed') AND x.reversal_of_id IS NULL AND $w1
        UNION ALL SELECT 'gf', v.id, v.reference, COALESCE(x.transfer_group, x.reference), v.posted_at, x.amount, 'cash', 'taken_back', x.created_by, a.customer_id, a.account_number, -1, x.reference, v.reversal_reason, v.txn_date, v.posted_at, x.txn_date
            FROM savings_transactions v JOIN savings_transactions x ON x.tenant_id = v.tenant_id AND x.id = v.reversal_of_id AND x.txn_date < v.txn_date JOIN savings_accounts a ON a.tenant_id = x.tenant_id AND a.id = x.savings_account_id
            WHERE v.tenant_id = ? AND v.status = 'posted' AND v.txn_date = ? AND x.txn_type = 'deposit' AND x.teller_session_id IS NOT NULL AND $w1
        UNION ALL SELECT 'fee', f.id, f.reference, f.reference, f.posted_at, f.amount, f.method, f.status, f.created_by, f.customer_id, k.loan_account_number, IF(f.status = 'posted' OR v.txn_date > f.txn_date, 1, 0), v.reference, v.reversal_reason, v.txn_date, v.posted_at, f.txn_date
            FROM loan_fee_payments f JOIN customers k ON k.tenant_id = f.tenant_id AND k.id = f.customer_id LEFT JOIN loan_fee_payments v ON v.tenant_id = f.tenant_id AND v.reversal_of_id = f.id
            WHERE f.tenant_id = ? AND f.txn_date = ? AND f.teller_session_id IS NOT NULL AND f.status IN ('posted','reversed') AND f.reversal_of_id IS NULL AND $w3
        UNION ALL SELECT 'fee', v.id, v.reference, f.reference, v.posted_at, f.amount, f.method, 'taken_back', f.created_by, f.customer_id, k.loan_account_number, -1, f.reference, v.reversal_reason, v.txn_date, v.posted_at, f.txn_date
            FROM loan_fee_payments v JOIN loan_fee_payments f ON f.tenant_id = v.tenant_id AND f.id = v.reversal_of_id AND f.txn_date < v.txn_date JOIN customers k ON k.tenant_id = f.tenant_id AND k.id = f.customer_id
            WHERE v.tenant_id = ? AND v.status = 'posted' AND v.txn_date = ? AND v.method <> 'transfer' AND f.teller_session_id IS NOT NULL AND $w3
        UNION ALL SELECT 'loan', r.id, r.reference, r.reference, r.posted_at, r.amount, r.method, r.status, r.created_by, l.customer_id, COALESCE(k.loan_account_number, l.loan_number), IF(r.status = 'posted' OR v.txn_date > r.txn_date, 1, 0), v.reference, v.reversal_reason, v.txn_date, v.posted_at, r.txn_date
            FROM loan_repayments r JOIN loans l ON l.tenant_id = r.tenant_id AND l.id = r.loan_id JOIN customers k ON k.tenant_id = l.tenant_id AND k.id = l.customer_id LEFT JOIN loan_repayments v ON v.tenant_id = r.tenant_id AND v.reversal_of_id = r.id
            WHERE r.tenant_id = ? AND r.txn_date = ? AND (r.teller_session_id IS NOT NULL OR r.method = 'bank') AND r.status IN ('posted','reversed') AND r.reversal_of_id IS NULL AND $w2
        UNION ALL SELECT 'loan', v.id, v.reference, r.reference, v.posted_at, r.amount, r.method, 'taken_back', r.created_by, l.customer_id, COALESCE(k.loan_account_number, l.loan_number), -1, r.reference, v.reversal_reason, v.txn_date, v.posted_at, r.txn_date
            FROM loan_repayments v JOIN loan_repayments r ON r.tenant_id = v.tenant_id AND r.id = v.reversal_of_id AND r.txn_date < v.txn_date JOIN loans l ON l.tenant_id = r.tenant_id AND l.id = r.loan_id JOIN customers k ON k.tenant_id = l.tenant_id AND k.id = l.customer_id
            WHERE v.tenant_id = ? AND v.status = 'posted' AND v.txn_date = ? AND v.method <> 'transfer' AND (r.teller_session_id IS NOT NULL OR r.method = 'bank') AND $w2";
    return [$sql, [$t, $date, ...$p1, $t, $date, ...$p1, $t, $date, ...$p3, $t, $date, ...$p3, $t, $date, ...$p2, $t, $date, ...$p2]];
}
/** The entries that count, newest first, for one officer or for everybody. */
function call_over_list(int $t, string $scope, string $date, ?int $cashier = null, int $limit = 0): array
{
    [$sql, $p] = call_over_rows($t, $scope, $date); return q("SELECT d.*, c.display_name, u.full_name AS cashier FROM ($sql) d JOIN customers c ON c.tenant_id = ? AND c.id = d.customer_id LEFT JOIN users u ON u.tenant_id = ? AND u.id = d.by_id WHERE d.sign = 1" . ($cashier !== null ? ' AND d.by_id = ?' : '') . ' ORDER BY d.posted_at DESC, d.type, d.id DESC' . ($limit > 0 ? " LIMIT $limit" : ''), [...$p, $t, $t, ...($cashier !== null ? [$cashier] : [])])->fetchAll();
}
const NO_ENTRIES = ['n' => 0, 'gf' => '0', 'loan' => '0', 'fee' => '0', 'total' => '0', 'cash' => '0', 'back' => '0', 'got' => ['amount' => '0', 'gf' => '0', 'loan' => '0', 'fee' => '0', 'short' => '0']];
/** Totals by officer: how many entries count, guaranteed fund, loan repayments, fees, all together, how much of it was cash, and the cash that was handed in and confirmed. */
function call_over_sums(int $t, string $scope, string $date): array
{
    [$sql, $p] = call_over_rows($t, $scope, $date); $out = [];
    foreach (q("SELECT d.by_id, SUM(d.sign = 1) AS n, SUM(IF(d.sign = -1, d.amount, 0)) AS back, SUM(IF(d.type = 'gf', d.sign * d.amount, 0)) AS gf, SUM(IF(d.type = 'loan', d.sign * d.amount, 0)) AS loan, SUM(IF(d.type = 'fee', d.sign * d.amount, 0)) AS fee, SUM(d.sign * d.amount) AS total, SUM(IF(d.method = 'cash', d.sign * d.amount, 0)) AS cash FROM ($sql) d GROUP BY d.by_id", $p) as $r) { $out[(int) $r['by_id']] = ['n' => (int) $r['n']] + $r + NO_ENTRIES; }
    foreach (q("SELECT user_id, SUM(amount) AS amount, SUM(COALESCE(gf_amount, 0)) AS gf, SUM(COALESCE(loan_amount, amount)) AS loan, SUM(fee_amount) AS fee, SUM(shortage) AS short FROM cashier_bankings WHERE tenant_id = ? AND business_date = ? AND status = 'received' GROUP BY user_id", [$t, $date]) as $b) { $out[(int) $b['user_id']] = ['got' => $b] + ($out[(int) $b['user_id']] ?? NO_ENTRIES); }
    return $out;
}
/** The cash still to be handed in: [guaranteed fund, loan repayments, fees]. More taken back than entered in one of them is taken off the others. */
function call_over_due(array $s): array
{
    $v = [bcsub((string) $s['gf'], (string) $s['got']['gf'], 4), bcsub(bcsub(bcsub((string) $s['cash'], (string) $s['gf'], 4), (string) $s['fee'], 4), (string) $s['got']['loan'], 4), bcsub((string) $s['fee'], (string) $s['got']['fee'], 4)];
    foreach ($v as $i => $n) { if (bccomp($n, '0', 4) >= 0) { continue; } foreach ($v as $k => $x) { if ($k !== $i && bccomp($n, '0', 4) < 0 && bccomp($x, '0', 4) > 0) { $n = bcadd($x, $n, 4); $v[$k] = bccomp($n, '0', 4) > 0 ? $n : '0'; if (bccomp($n, '0', 4) > 0) { $n = '0'; } } } $v[$i] = $n; } return $v;
}
function due_sum(array $s): string { return array_reduce(call_over_due($s), static fn($a, $b) => bcadd($a, $b, 4), '0'); }
/** The cash that was really received from an officer: what was confirmed, less what was missing and accepted. */
function cash_got(array $s): string { return bcsub((string) $s['got']['amount'], (string) $s['got']['short'], 4); }
/** Where the figures of an officer stand: [colour, words, state]. The state is none, open (the accountant can confirm) or confirmed. */
function call_over_match(array $s, string $currency): array
{
    $left = due_sum($s); $c = bccomp($left, '0', 4); $some = bccomp((string) $s['got']['amount'], '0', 4) > 0;
    if ($c > 0) { return ['warn', $some ? money($left, $currency) . ' more was entered after the confirmation' : 'Not confirmed yet', 'open']; } if (!$some) { return ['', $s['n'] > 0 ? 'No cash to hand in' : 'No entries', 'none']; }
    $short = (string) $s['got']['short']; $lost = bccomp($short, '0', 4) > 0;
    return [$lost ? 'warn' : 'good', 'Confirmed' . ($lost ? ', ' . money($short, $currency) . ' short' : '') . ($c < 0 ? ', and ' . money(ltrim($left, '-'), $currency) . ' was reversed after that' : ''), 'confirmed'];
}
/** Every officer that this person may see: whoever has a till or takes loan applications, and anybody else with entries on the day. */
function call_over_people(int $t, string $scope, array $sums): array
{
    $me = $GLOBALS['kudixAccount']; $all = $scope === 'tenant'; $see = $all ? [] : my_branches(); $people = [];
    $ids = array_values(array_unique([(int) $me['id'], ...array_keys($sums), ...array_keys(officers($t)), ...array_map('intval', q("SELECT user_id FROM tellers WHERE tenant_id = ? AND status = 'active'", [$t])->fetchAll(PDO::FETCH_COLUMN))])); $in = implode(',', array_fill(0, count($ids), '?'));
    foreach (q("SELECT u.id, u.full_name, u.status, (SELECT GROUP_CONCAT(a.name ORDER BY a.name SEPARATOR ', ') FROM areas a WHERE a.tenant_id = u.tenant_id AND a.cashier_user_id = u.id AND a.is_active = 1) AS areas, (SELECT GROUP_CONCAT(b.branch_id) FROM user_branches b WHERE b.tenant_id = u.tenant_id AND b.user_id = u.id) AS branches, l.id AS teller, l.branch_id AS till_branch, l.cash_account_id, k.name AS till FROM users u LEFT JOIN tellers l ON l.tenant_id = u.tenant_id AND l.user_id = u.id AND l.status = 'active' LEFT JOIN cash_accounts k ON k.tenant_id = l.tenant_id AND k.id = l.cash_account_id WHERE u.tenant_id = ? AND u.id IN ($in) ORDER BY u.full_name", [$t, ...$ids]) as $u) {
        $u['id'] = (int) $u['id']; $busy = isset($sums[$u['id']]); $near = $all || array_intersect($see, array_map('intval', explode(',', (string) $u['branches']))) !== []; if ($u['id'] !== (int) $me['id'] && (!$near || (!$busy && $u['status'] === 'disabled'))) { continue; } if ($u['id'] === (int) $me['id'] && !$busy && $u['teller'] === null) { continue; } $people[$u['id']] = $u;
    }
    uasort($people, static fn($a, $b) => [$a['id'] !== (int) $me['id'], $a['full_name']] <=> [$b['id'] !== (int) $me['id'], $b['full_name']]); return $people;
}
/** What the till can still hand over of an amount. Cash that was paid out of it, for a loan for example, is no longer there. */
function till_gives(int $t, int $cash, string $sum): string { $has = (string) q('SELECT balance FROM cash_accounts WHERE tenant_id = ? AND id = ?', [$t, $cash])->fetchColumn(); return bcadd(bccomp($has, $sum, 4) < 0 ? $has : $sum, '0', 4); }
/** The button with which the accountant confirms that the cash of an officer was received, or nothing. The General Manager has a second one, for cash that is missing. */
function confirm_figures_button(array $u, array $s, string $currency, bool $today): string
{
    $me = $GLOBALS['kudixAccount']; if (!$today || $me['tenant_status'] === 'read_only' || (int) $u['id'] === (int) $me['id'] || call_over_match($s, $currency)[2] !== 'open' || !receives_cash((int) $u['till_branch'])) { return ''; } [$gf, $loan, $fee] = call_over_due($s); $sum = due_sum($s); $give = till_gives((int) $me['tenant_id'], (int) $u['cash_account_id'], $sum); $out = bcsub($sum, $give, 4);
    $ask = post_form('confirm', '<input type="hidden" name="row" value="' . (int) $u['id'] . '"><input type="hidden" name="amount" value="' . e($sum . '/' . $give) . '">', 'Confirm cash', 'Did you count ' . money($give, $currency) . ' in cash from ' . $u['full_name'] . '? Guaranteed fund ' . money($gf) . ', loan repayments ' . money($loan) . (bccomp($fee, '0', 4) > 0 ? ', processing and application fees ' . money($fee) : '') . '.' . (bccomp($out, '0', 4) > 0 ? ' ' . money($out, $currency) . ' of it was already paid out of the till.' : '') . ' It then goes into the vault.', 'btn-sm btn-primary');
    return can('cash.approve') && bccomp($give, '0', 4) > 0 ? '<div class="k-actions k-pairs">' . $ask . '<button type="button" class="btn btn-sm btn-outline-danger" data-short="' . (int) $u['id'] . '" data-seen="' . e($sum . '/' . $give) . '" data-name="' . e($u['full_name']) . '" data-say="' . e($u['full_name'] . ' should hand in ' . money($give, $currency) . '.') . '">Cash is short</button></div>' : $ask;
}
/** Where the General Manager accepts that cash of an officer is missing: what was counted, and why. $back is where to return: 'day' for the day close, or the number of the officer whose report is open. */
function shortage_box(string $currency, string $back = ''): void
{
    if (!can('cash.approve') || $GLOBALS['kudixAccount']['tenant_status'] === 'read_only') { return; }
    echo '<dialog class="k-ask-box" id="short" aria-labelledby="shortTitle"><h2 id="shortTitle">Accept missing cash</h2><p id="shortSay"></p><form method="post" action="call_over.php' . (ctype_digit($back) ? '?cashier=' . $back : '') . '">' . csrf_field() . '<input type="hidden" name="do" value="shortage"><input type="hidden" name="row"><input type="hidden" name="amount"><input type="hidden" name="back" value="' . e($back) . '">'
        . field('counted', "Cash you counted, in $currency", '', 'text', ['required' => true, 'inputmode' => 'decimal', 'maxlength' => 20, 'autocomplete' => 'off']) . field('reason', 'Why is it short?', '', 'textarea', ['required' => true, 'rows' => 2, 'minlength' => 5, 'maxlength' => 300]) . '<p class="form-text">The cash you counted goes into the vault. The missing part is written down as a shortage of this officer, with your name and reason, and the day can close.</p><div class="d-flex justify-content-end gap-2"><button type="button" class="btn btn-outline-secondary" data-shut>Cancel</button><button class="btn btn-danger">Accept the shortage</button></div></form></dialog>'
        . '<script nonce="' . KUDIX_NONCE . '">(() => { const box = document.getElementById(\'short\'), f = box.querySelector(\'form\'); document.addEventListener(\'click\', ev => { const b = ev.target.closest(\'[data-short]\'); if (!b) return; f.reset(); f.elements.row.value = b.dataset.short; f.elements.amount.value = b.dataset.seen; document.getElementById(\'shortSay\').textContent = b.dataset.say; box.showModal(); }); box.addEventListener(\'click\', ev => { if (ev.target === box || ev.target.closest(\'[data-shut]\')) box.close(); }); })();</script>';
}
/** The figures of every officer side by side, those with entries first. */
function figures_table(array $people, array $sums, string $date, string $currency, bool $today): void
{
    $all = array_fill(0, 5, '0'); $fees = gf_only() || array_filter($sums, static fn($s) => bccomp((string) $s['fee'], '0', 4) !== 0) !== []; $num = static fn(string $v, bool $strong = false, string $tone = ''): string => '<td class="k-num' . $tone . '">' . ($strong ? '<strong>' : '') . (bccomp($v, '0', 4) < 0 ? '-' : '') . e(money(ltrim($v, '-'))) . ($strong ? '</strong>' : '') . '</td>'; $rows = $idle = '';
    foreach ($people as $id => $u) {
        $s = $sums[$id] ?? NO_ENTRIES; $m = call_over_match($s, $currency); $v = [(string) $s['gf'], (string) $s['loan'], (string) $s['total'], cash_got($s), (string) $s['fee']]; foreach ($v as $i => $n) { $all[$i] = bcadd($all[$i], $n, 4); } $link = '<a class="k-pickname" href="call_over.php?cashier=' . $id . '">' . e($u['full_name']) . ($id === (int) $GLOBALS['kudixAccount']['id'] ? ' (you)' : '') . '</a>';
        $line = '<tr' . (isset($sums[$id]) ? '' : ' class="is-idle"') . '><td>' . $link . '<br><small class="k-areas">' . e($u['areas'] ?? $u['till'] ?? 'No area') . '</small></td>' . $num($v[0]) . $num($v[1], false, ' k-bad') . ($fees ? $num($v[4]) : '') . $num($v[2], true) . '<td class="k-wrap-cell">' . ($m[0] === '' ? '<span class="k-held">' : '<span class="k-status is-' . $m[0] . '">') . e($m[1]) . '</span>' . (bccomp((string) $s['total'], (string) $s['cash'], 4) !== 0 ? '<br><small>' . e(money(bcsub((string) $s['total'], (string) $s['cash'], 4))) . ' was not paid in cash' . '</small>' : '') . '</td><td class="k-noprint">' . confirm_figures_button($u, $s, $currency, $today) . '</td></tr>'; if (isset($sums[$id])) { $rows .= $line; } else { $idle .= $line; }
    }
    echo '<div class="table-responsive"><table class="table k-stripes"><thead><tr><th>Officer</th><th class="k-num">' . (gf_only() ? 'Guaranteed fund' : 'Deposits') . ' (' . e($currency) . ')</th><th class="k-num">Loan repayments (' . e($currency) . ')</th>' . ($fees ? '<th class="k-num">Fees (' . e($currency) . ')</th>' : '') . '<th class="k-num">Total (' . e($currency) . ')</th><th>Cash</th><th class="k-noprint"></th></tr></thead><tbody>' . $rows . $idle . '</tbody><tfoot><tr><th>All officers</th>' . str_replace(['<td', '</td>'], ['<th', '</th>'], $num($all[0]) . $num($all[1], false, ' k-bad') . ($fees ? $num($all[4]) : '') . $num($all[2])) . '<th>' . e(money($all[3])) . ' confirmed</th><th class="k-noprint"></th></tr></tfoot></table></div>';
}
/** The officers whose cash of a day is not confirmed: [name, what is missing]. */
function figures_open(int $t, string $date, string $currency, ?int $user = null): array
{
    $r = []; foreach (call_over_sums($t, 'tenant', $date) as $id => $s) { if (($user === null || $user === $id) && call_over_match($s, $currency)[2] === 'open') { $r[] = [(string) q('SELECT full_name FROM users WHERE tenant_id = ? AND id = ?', [$t, $id])->fetchColumn(), money(due_sum($s), $currency) . ' in cash is not confirmed yet']; } } return $r;
}
/** Whether this person receives the cash of officers in a branch: whoever moves cash, or approves it. */
function receives_cash(int $branch): bool
{
    foreach (['cash.transfer', 'cash.approve'] as $k) { $s = $GLOBALS['kudixAccount']['permissions'][$k] ?? ''; if ($s === 'tenant' || ($s === 'branch' && in_array($branch, my_branches(), true))) { return true; } } return false;
}
/** The accountant counted the cash of an officer. It must be what the officer entered. The cash leaves the till and goes into the vault of the branch. $seen holds what stood on the screen of the accountant: the entries and the cash, with a stroke between them.
 * When cash is missing, the General Manager gives what was counted and why. The missing part leaves the till as a shortage, which waits under Shortages and overages until somebody bears it. */
function confirm_figures(int $t, array $day, int $user, string $seen, ?string $counted = null, string $why = ''): string
{
    $me = $GLOBALS['kudixAccount']; $date = $day['business_date']; $cur = $day['currency']; $l = one("SELECT * FROM tellers WHERE tenant_id = ? AND user_id = ?", [$t, $user]); need($l !== null, 'This person has no till.'); need(receives_cash((int) $l['branch_id']), 'You do not receive cash in that branch.');
    $v = one("SELECT id FROM cash_accounts WHERE tenant_id = ? AND branch_id = ? AND cash_type = 'vault' AND is_active = 1 ORDER BY id LIMIT 1", [$t, $l['branch_id']]); need($v !== null, 'This branch has no vault to put the cash in. Add one under Tills and vaults.'); $ids = [(int) $l['cash_account_id'], (int) $v['id']]; sort($ids); $c = []; foreach ($ids as $i) { $c[$i] = lock_cash($t, $i); } $till = $c[(int) $l['cash_account_id']]; $vault = $c[(int) $v['id']];
    $s = call_over_sums($t, 'tenant', $date)[$user] ?? NO_ENTRIES; need(call_over_match($s, $cur)[2] === 'open', 'There is no cash to confirm for this officer.'); [$gf, $loan, $fee] = call_over_due($s); $sum = due_sum($s); $give = till_gives($t, (int) $till['id'], $sum); need($seen === "$sum/$give", 'The entries changed while you were looking. The cash is now ' . money($give, $cur) . '. Check again.');
    $short = '0'; if ($counted !== null) {
        $s = $me['permissions']['cash.approve'] ?? ''; need($s === 'tenant' || ($s === 'branch' && in_array((int) $l['branch_id'], my_branches(), true)), 'Only the General Manager accepts missing cash.'); need($user !== (int) $me['id'], 'Someone else must decide about your own cash.'); need(mb_strlen($why) >= 5, 'Write why the cash is short.');
        $n = parse_money($counted, (int) $day['currency_decimals']); need($n !== null, 'Enter the cash you counted as an amount, for example 50 or 0.'); need(bccomp($n, $give, 4) < 0, 'That is not short. The officer should hand in ' . money($give, $cur) . '. Press Confirm cash instead.'); $short = bcsub($give, $n, 4); $give = bcadd($n, '0', 4);
    }
    $own = second_person($day, $user, $sum, 'Someone else must confirm your cash.'); $ref = tenant_number($t, 'cash_banking', 'HI-'); $j = null; $paid = bcsub(bcsub($sum, $give, 4), $short, 4); $lost = bccomp($short, '0', 4) > 0; $got = bccomp($give, '0', 4) > 0; $note = bccomp($paid, '0', 4) === 0 ? null : money($paid, $cur) . ' of it was already paid out of the till';
    if ($got || $lost) {
        $x = till_session($t, (int) $till['id']); need($x !== null || (gf_only() && !$lost && one("SELECT id FROM teller_sessions WHERE tenant_id = ? AND teller_id = ? AND status = 'pending_close'", [$t, $l['id']]) === null), $till['name'] . ' is not open. ' . (gf_only() ? 'Open it under Tills.' : 'Ask the officer to open it.'));
        $j = post_journal($t, ['branch' => (int) $till['branch_id'], 'date' => $date, 'currency' => $cur, 'source' => 'cash', 'reference' => $ref, 'description' => $till['name'] . ' to ' . $vault['name'] . ($lost ? ', ' . money($short, $cur) . ' short' : ''), 'maker' => $user] + ($lost ? ['approver' => (int) $me['id']] : []), [...($got ? [[(int) $vault['branch_id'], (int) $vault['gl_account_id'], $give, null, 'cash_account', (int) $vault['id']]] : []), ...($lost ? [[(int) $till['branch_id'], gl_account($t, 'cash.shortage', $date, (int) $till['branch_id']), $short, null, 'teller_session', (int) $x['id'], mb_substr($why, 0, 255)]] : []), [(int) $till['branch_id'], (int) $till['gl_account_id'], '-' . bcadd($give, $short, 4), null, 'cash_account', (int) $till['id']]]);
        $o = ['journal' => $j, 'date' => $date, 'type' => 'transfer', 'source' => 'cashier_banking', 'reference' => $ref, 'maker' => $user, 'approver' => (int) $me['id']]; if ($got) { move_cash($t, $till, $x, 'out', $give, $o); move_cash($t, $vault, null, 'in', $give, $o); }
        // The missing cash leaves the till now, so it counts among the movements of the session. The till then closes on what is really in it.
        if ($lost) { move_cash($t, $till, $x, 'out', $short, ['type' => 'shortage', 'notes' => $why] + $o); q('UPDATE teller_sessions SET total_out = total_out + ? WHERE tenant_id = ? AND id = ?', [$short, $t, $x['id']]); }
    }
    q("INSERT INTO cashier_bankings (tenant_id, branch_id, user_id, business_date, currency, amount, gf_amount, loan_amount, fee_amount, shortage, decision_note, note, reference, cash_account_id, status, journal_entry_id, decided_by, decided_at, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'received', ?,?, UTC_TIMESTAMP(), ?)", [$t, $till['branch_id'], $user, $date, $cur, $sum, $gf, $loan, $fee, $short, $lost ? $why : null, $note, $ref, $till['id'], $j, $me['id'], $me['id']]);
    audit($lost ? 'cash.shortage_accepted' : 'cash.figures_confirmed', 'success', ($lost ? ['reason' => $why] : []) + ['branch_id' => $till['branch_id'], 'target_type' => 'cashier_banking', 'target_id' => $GLOBALS['db']->lastInsertId(), 'after' => ['reference' => $ref, 'cashier' => $user, 'amount' => $sum, 'gf' => $gf, 'loan' => $loan, 'fee' => $fee, 'cash_moved' => $give, 'short' => $short, 'journal' => $j, 'own_entry' => $own]]);
    if ($lost) { book_case($t, $day, $till, 'shortage', $short, (int) $x['id'], $j, $why); }
    notify_user($t, $user, 'Your cash was confirmed', $me['full_name'] . ' received ' . money($give, $cur) . ' in cash from you, for entries of ' . money($sum, $cur) . '.' . ($lost ? ' ' . money($short, $cur) . ' was missing: ' . $why : ''), "call_over.php?cashier=$user");
    if ($lost) { notify_holders($t, ['cash.transfer'], (int) $till['branch_id'], 'Missing cash was accepted', $me['full_name'] . ' accepted that ' . money($short, $cur) . ' of the cash of ' . q('SELECT full_name FROM users WHERE tenant_id = ? AND id = ?', [$t, $user])->fetchColumn() . ' is missing: ' . $why, 'cash_differences.php', (int) $me['id']); } return $give;
}

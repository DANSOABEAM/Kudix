// The call over report: what each cashier entered on a day, the GF deposits and the loan repayments, and what was sent to the bank.
// An entry taken back on the same day counts for nothing. Taken back on a later day, it still counts on its own day and is subtracted on the later one.

/** SQL for the entries of one day, one row for each receipt. 'sign' is 1 (counts), 0 (cancelled the same day) or -1 (an older entry taken back on this day). 'by_id' is the cashier who took the money. */
function call_over_rows(int $t, string $scope, string $date): array
{
    $me = (int) $GLOBALS['kudixAccount']['id']; $see = static function (string $x) use ($scope, $me): array { [$w, $p] = branch_filter($scope === 'own' ? 'branch' : $scope, "$x.branch_id"); return ["($w OR $x.created_by = ?)", [...$p, $me]]; }; [$w1, $p1] = $see('x'); [$w2, $p2] = $see('r');
    $sql = "SELECT 'gf' AS type, x.id, x.reference, COALESCE(x.transfer_group, x.reference) AS receipt, x.posted_at, x.amount, 'cash' AS method, x.status, x.created_by AS by_id, a.customer_id, a.account_number, IF(x.status = 'posted' OR v.txn_date > x.txn_date, 1, 0) AS sign, v.reference AS undone_by, v.reversal_reason AS reason, v.txn_date AS undone_on, v.posted_at AS undone_at, x.txn_date AS taken_on
            FROM savings_transactions x JOIN savings_accounts a ON a.tenant_id = x.tenant_id AND a.id = x.savings_account_id LEFT JOIN savings_transactions v ON v.tenant_id = x.tenant_id AND v.reversal_of_id = x.id
            WHERE x.tenant_id = ? AND x.txn_date = ? AND x.txn_type = 'deposit' AND x.teller_session_id IS NOT NULL AND x.status IN ('posted','reversed') AND x.reversal_of_id IS NULL AND $w1
        UNION ALL SELECT 'gf', v.id, v.reference, COALESCE(x.transfer_group, x.reference), v.posted_at, x.amount, 'cash', 'taken_back', x.created_by, a.customer_id, a.account_number, -1, x.reference, v.reversal_reason, v.txn_date, v.posted_at, x.txn_date
            FROM savings_transactions v JOIN savings_transactions x ON x.tenant_id = v.tenant_id AND x.id = v.reversal_of_id AND x.txn_date < v.txn_date JOIN savings_accounts a ON a.tenant_id = x.tenant_id AND a.id = x.savings_account_id
            WHERE v.tenant_id = ? AND v.status = 'posted' AND v.txn_date = ? AND x.txn_type = 'deposit' AND x.teller_session_id IS NOT NULL AND $w1
        UNION ALL SELECT 'loan', r.id, r.reference, r.reference, r.posted_at, r.amount, r.method, r.status, r.created_by, l.customer_id, COALESCE(k.loan_account_number, l.loan_number), IF(r.status = 'posted' OR v.txn_date > r.txn_date, 1, 0), v.reference, v.reversal_reason, v.txn_date, v.posted_at, r.txn_date
            FROM loan_repayments r JOIN loans l ON l.tenant_id = r.tenant_id AND l.id = r.loan_id JOIN customers k ON k.tenant_id = l.tenant_id AND k.id = l.customer_id LEFT JOIN loan_repayments v ON v.tenant_id = r.tenant_id AND v.reversal_of_id = r.id
            WHERE r.tenant_id = ? AND r.txn_date = ? AND (r.teller_session_id IS NOT NULL OR r.method = 'bank') AND r.status IN ('posted','reversed') AND r.reversal_of_id IS NULL AND $w2
        UNION ALL SELECT 'loan', v.id, v.reference, r.reference, v.posted_at, r.amount, r.method, 'taken_back', r.created_by, l.customer_id, COALESCE(k.loan_account_number, l.loan_number), -1, r.reference, v.reversal_reason, v.txn_date, v.posted_at, r.txn_date
            FROM loan_repayments v JOIN loan_repayments r ON r.tenant_id = v.tenant_id AND r.id = v.reversal_of_id AND r.txn_date < v.txn_date JOIN loans l ON l.tenant_id = r.tenant_id AND l.id = r.loan_id JOIN customers k ON k.tenant_id = l.tenant_id AND k.id = l.customer_id
            WHERE v.tenant_id = ? AND v.status = 'posted' AND v.txn_date = ? AND (r.teller_session_id IS NOT NULL OR r.method = 'bank') AND $w2";
    return [$sql, [$t, $date, ...$p1, $t, $date, ...$p1, $t, $date, ...$p2, $t, $date, ...$p2]];
}
/** The entries themselves, newest first, for one cashier or for everybody. */
function call_over_list(int $t, string $scope, string $date, ?int $cashier = null, int $limit = 0): array
{
    [$sql, $p] = call_over_rows($t, $scope, $date); return q("SELECT d.*, c.display_name, u.full_name AS cashier FROM ($sql) d JOIN customers c ON c.tenant_id = ? AND c.id = d.customer_id LEFT JOIN users u ON u.tenant_id = ? AND u.id = d.by_id" . ($cashier !== null ? ' WHERE d.by_id = ?' : '') . ' ORDER BY d.posted_at DESC, d.type, d.id DESC' . ($limit > 0 ? " LIMIT $limit" : ''), [...$p, $t, $t, ...($cashier !== null ? [$cashier] : [])])->fetchAll();
}
/** Totals by cashier: how many entries count, GF, loan repayments, both together, how much of it was cash, and what was sent to the bank (null when nothing was). */
function call_over_sums(int $t, string $scope, string $date): array
{
    [$sql, $p] = call_over_rows($t, $scope, $date); $out = []; $none = ['n' => 0, 'gf' => '0', 'loan' => '0', 'total' => '0', 'cash' => '0', 'undone' => 0, 'bank' => null];
    foreach (q("SELECT d.by_id, SUM(d.sign = 1) AS n, SUM(d.sign = 0) AS undone, SUM(IF(d.type = 'gf', d.sign * d.amount, 0)) AS gf, SUM(IF(d.type = 'loan', d.sign * d.amount, 0)) AS loan, SUM(d.sign * d.amount) AS total, SUM(IF(d.method = 'cash', d.sign * d.amount, 0)) AS cash FROM ($sql) d GROUP BY d.by_id", $p) as $r) { $out[(int) $r['by_id']] = ['n' => (int) $r['n'], 'undone' => (int) $r['undone']] + $r + $none; }
    foreach (q("SELECT user_id, SUM(amount) AS amount, SUM(status = 'waiting') AS waiting FROM cashier_bankings WHERE tenant_id = ? AND business_date = ? AND status IN ('waiting','received') GROUP BY user_id", [$t, $date]) as $b) { $out[(int) $b['user_id']] = ['bank' => $b] + ($out[(int) $b['user_id']] ?? $none); }
    return $out;
}
/** Compares the cash of a cashier with what was sent to the bank: [colour, words]. */
function call_over_match(array $s, string $currency): array
{
    if ($s['bank'] === null) { return bccomp($s['cash'], '0', 4) === 0 ? ['', 'Nothing to send'] : ['warn', 'Not sent to the bank yet']; } $d = bcsub($s['bank']['amount'], $s['cash'], 4);
    return match (bccomp($d, '0', 4)) { 0 => (int) $s['bank']['waiting'] === 0 ? ['good', 'Matches'] : ['warn', 'Matches, waiting for the accountant'], -1 => ['bad', 'Short by ' . money(ltrim($d, '-'), $currency)], default => ['bad', 'Over by ' . money($d, $currency)] };
}
/** Cash taken to the bank, with the bank and the people. $where may use b (the deposit). */
function bankings(int $t, string $scope, string $where, array $p): array
{
    [$w, $r] = branch_filter($scope === 'own' ? 'branch' : $scope, 'b.branch_id'); return q("SELECT b.*, u.full_name AS cashier, k.bank_name, k.account_number, v.full_name AS decider FROM cashier_bankings b JOIN users u ON u.tenant_id = b.tenant_id AND u.id = b.user_id LEFT JOIN bank_accounts k ON k.tenant_id = b.tenant_id AND k.id = b.bank_account_id LEFT JOIN users v ON v.tenant_id = b.tenant_id AND v.id = b.decided_by WHERE b.tenant_id = ? AND ($w OR b.user_id = ?) AND $where ORDER BY b.id", [$t, ...$r, (int) $GLOBALS['kudixAccount']['id'], ...$p])->fetchAll();
}
/** Whether this person receives bank slips in a branch: whoever moves cash, or approves it. */
function receives_slips(int $branch): bool
{
    foreach (['cash.transfer', 'cash.approve'] as $k) { $s = $GLOBALS['kudixAccount']['permissions'][$k] ?? ''; if ($s === 'tenant' || ($s === 'branch' && in_array($branch, my_branches(), true))) { return true; } } return false;
}
/** A cashier took cash from their till to the bank. It stays in the till's records until the accountant has the slip. */
function send_to_bank(int $t, array $day, string $date, int $bank, string $amount, string $slip, string $note, ?string $file): string
{
    $me = $GLOBALS['kudixAccount']; $cur = $day['currency']; $till = my_till($t, $day); $cash = $till['cash']; $n = parse_money($amount, (int) $day['currency_decimals']); need($n !== null && bccomp($n, '0', 4) > 0, 'Enter the amount on the bank slip.'); need($slip !== '', 'Enter the number on the bank slip.'); need($date <= $day['business_date'], 'Choose a day that has begun.');
    $b = one('SELECT * FROM bank_accounts WHERE tenant_id = ? AND id = ? AND is_active = 1', [$t, $bank]); need($b !== null, 'Choose the bank account.'); need($b['currency'] === $cur, 'That bank account is in another currency.');
    $free = bcsub($cash['balance'], (string) q("SELECT (SELECT COALESCE(SUM(amount),0) FROM cashier_bankings WHERE tenant_id = ? AND cash_account_id = ? AND status = 'waiting') + (SELECT COALESCE(SUM(amount),0) FROM cash_transfers WHERE tenant_id = ? AND from_cash_account_id = ? AND status = 'initiated')", [$t, $cash['id'], $t, $cash['id']])->fetchColumn(), 4); need(bccomp($n, $free, 4) <= 0, 'Your till has only ' . money(bccomp($free, '0', 4) > 0 ? $free : '0', $cur) . ' left to send.');
    need(one("SELECT id FROM cashier_bankings WHERE tenant_id = ? AND bank_account_id = ? AND bank_reference = ? AND status IN ('waiting','received') LIMIT 1", [$t, $bank, $slip]) === null, "Slip $slip has already been entered for this bank account."); $ref = tenant_number($t, 'cash_banking', 'BD-');
    q('INSERT INTO cashier_bankings (tenant_id, branch_id, user_id, business_date, currency, amount, bank_reference, note, reference, cash_account_id, bank_account_id, slip_path, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)', [$t, $cash['branch_id'], $me['id'], $date, $cur, $n, $slip, $note === '' ? null : $note, $ref, $cash['id'], $bank, $file, $me['id']]);
    audit('cash.taken_to_bank', 'success', ['branch_id' => $cash['branch_id'], 'target_type' => 'cashier_banking', 'target_id' => $GLOBALS['db']->lastInsertId(), 'after' => ['reference' => $ref, 'amount' => $n, 'slip' => $slip, 'bank' => $b['bank_name'], 'day' => $date]]);
    notify_holders($t, ['cash.transfer'], (int) $cash['branch_id'], 'A bank slip waits for you', $me['full_name'] . ' took ' . money($n, $cur) . ' to ' . $b['bank_name'] . ', slip ' . $slip . '. Check the slip and confirm it.', 'call_over.php?cashier=' . $me['id'] . '&date=' . $date, (int) $me['id']); return $ref;
}
/** The accountant has the slip, so the money leaves the till and goes into the bank account. Or the slip is refused, and the cash stays in the till. */
function decide_banking(int $t, array $day, int $id, bool $received, string $why): array
{
    $me = $GLOBALS['kudixAccount']; $find = static fn(string $lock = ''): ?array => one("SELECT * FROM cashier_bankings WHERE tenant_id = ? AND id = ? AND status = 'waiting'$lock", [$t, $id]); $x = $find(); need($x !== null, 'That slip is no longer waiting.'); need(receives_slips((int) $x['branch_id']), 'You do not receive bank slips in that branch.');
    $cash = lock_cash($t, (int) $x['cash_account_id']); $x = $find(' FOR UPDATE'); need($x !== null, 'That slip is no longer waiting.'); $own = second_person($day, (int) $x['user_id'], $x['amount'], 'Someone else must receive your bank slip.'); $j = null; $to = 'call_over.php?cashier=' . $x['user_id'] . '&date=' . $x['business_date'];
    if ($received) {
        $s = till_session($t, (int) $cash['id']); need($s !== null, $cash['name'] . ' is not open.'); $b = one('SELECT * FROM bank_accounts WHERE tenant_id = ? AND id = ?', [$t, $x['bank_account_id']]); $gl = static fn(int $g, string $n, ?string $sub = null, ?int $on = null): array => [(int) $cash['branch_id'], $g, $n, null, $sub, $on];
        $j = post_journal($t, ['branch' => (int) $cash['branch_id'], 'date' => $day['business_date'], 'currency' => $x['currency'], 'source' => 'cash', 'reference' => $x['reference'], 'description' => $cash['name'] . ' to ' . $b['bank_name'] . ', slip ' . $x['bank_reference'], 'maker' => (int) $x['user_id']], [$gl((int) $b['gl_account_id'], $x['amount']), $gl((int) $cash['gl_account_id'], '-' . $x['amount'], 'cash_account', (int) $cash['id'])]);
        move_cash($t, $cash, $s, 'out', $x['amount'], ['journal' => $j, 'date' => $day['business_date'], 'type' => 'bank_deposit', 'source' => 'cashier_banking', 'reference' => $x['reference'], 'notes' => 'Slip ' . $x['bank_reference'], 'maker' => (int) $x['user_id'], 'approver' => (int) $me['id']]);
    } else { need(mb_strlen($why) >= 3, 'Say why you refuse the slip.'); }
    q('UPDATE cashier_bankings SET status = ?, journal_entry_id = ?, decided_by = ?, decided_at = UTC_TIMESTAMP(), decision_note = ? WHERE tenant_id = ? AND id = ?', [$received ? 'received' : 'refused', $j, $me['id'], $why === '' ? null : $why, $t, $id]);
    audit($received ? 'cash.bank_slip_received' : 'cash.bank_slip_refused', 'success', ['branch_id' => $x['branch_id'], 'target_type' => 'cashier_banking', 'target_id' => $id, 'reason' => $why === '' ? null : $why, 'after' => ['reference' => $x['reference'], 'amount' => $x['amount'], 'journal' => $j, 'own_entry' => $own]]);
    notify_user($t, (int) $x['user_id'], $received ? 'Your bank slip was received' : 'Your bank slip was refused', $me['full_name'] . ($received ? ' received slip ' : ' refused slip ') . $x['bank_reference'] . ' of ' . money($x['amount'], $x['currency']) . ($received ? '. The money has left your till.' : ': ' . $why), $to); return $x;
}

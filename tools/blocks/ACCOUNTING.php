// Accounting: entries made by hand, balance checks, period and year closing, loan loss provisions and interest corrections.
//
//  * An entry made by hand is written at once but waits, outside the books, until a second person approves it.
//  * Control accounts follow customer, loan and cash records. They never take entries made by hand.
//  * Reports read posted journals only. Income, expense and cash flow leave out the year-end closing entry.

const ACCOUNT_TYPES = ['asset' => 'Asset', 'liability' => 'Liability', 'equity' => 'Equity', 'income' => 'Income', 'expense' => 'Expense'];
const ENTRY_TYPES = ['automatic' => 'Automatic', 'manual' => 'Ordinary entry', 'adjustment' => 'Period-end adjustment', 'opening' => 'Opening balance', 'reversal' => 'Reversal', 'closing' => 'Year-end closing'];
const HAND_ENTRIES = ['manual' => 'Ordinary entry', 'adjustment' => 'Period-end adjustment', 'opening' => 'Opening balance'];

/** Every ledger account by ID, in the order of its code. */
function gl_list(int $t): array { return array_column(q('SELECT * FROM gl_accounts WHERE tenant_id = ? ORDER BY code', [$t])->fetchAll(), null, 'id'); }
/** Accounts that take entries made by hand. */
function hand_accounts(int $t): array { return array_column(q('SELECT id, CONCAT(code, \' \', name) AS name FROM gl_accounts WHERE tenant_id = ? AND is_header = 0 AND is_control = 0 AND is_active = 1 ORDER BY code', [$t])->fetchAll(), 'name', 'id'); }
/**
 * Debits and credits of each account from posted journals: [account => [debit, credit]].
 * $where is an extra condition on l (lines) or j (entries), such as a branch filter.
 */
function gl_totals(int $t, ?string $from, ?string $to, string $where = '1 = 1', array $p = []): array
{
    $sql = "SELECT l.gl_account_id, SUM(l.debit) AS debit, SUM(l.credit) AS credit FROM journal_lines l JOIN journal_entries j ON j.tenant_id = l.tenant_id AND j.id = l.journal_entry_id AND j.status = 'posted' WHERE l.tenant_id = ?"; $v = [$t];
    if ($from !== null) { $sql .= ' AND j.entry_date >= ?'; $v[] = $from; } if ($to !== null) { $sql .= ' AND j.entry_date <= ?'; $v[] = $to; }
    $r = []; foreach (q("$sql AND $where GROUP BY l.gl_account_id", [...$v, ...$p]) as $x) { $r[(int) $x['gl_account_id']] = [$x['debit'], $x['credit']]; } return $r;
}
/** Debit less credit of one account. */
function gl_net(array $totals, int $id): string { return isset($totals[$id]) ? bcsub($totals[$id][0], $totals[$id][1], 4) : '0.0000'; }
/** Balance of ledger accounts now, debit less credit. */
function gl_balance(int $t, array $ids): string { $s = '0'; if ($ids === []) { return $s; } foreach (gl_totals($t, null, null, 'l.gl_account_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')', array_values($ids)) as $x) { $s = bcadd($s, bcsub($x[0], $x[1], 4), 4); } return $s; }
/** Accounts that a mapping key uses or has used. */
function mapped_accounts(int $t, string $key): array { return array_map('intval', q('SELECT DISTINCT m.gl_account_id FROM gl_mappings m JOIN gl_mapping_keys k ON k.id = m.mapping_key_id WHERE m.tenant_id = ? AND k.mapping_key = ?', [$t, $key])->fetchAll(PDO::FETCH_COLUMN)); }

/** Interest earned but not yet paid, rounded once for each branch and ledger account, as the ledger holds it. */
function interest_owed(int $t): string { $sum = '0'; foreach (interest_groups($t, (string) q('SELECT business_date FROM tenant_settings WHERE tenant_id = ?', [$t])->fetchColumn()) as $g) { $sum = bcadd($sum, money_round($g['owed'], 2), 4); } return $sum; }
/** Unpaid interest by branch and payable account, including the fraction of a pesewa left on closed accounts. */
function interest_groups(int $t, string $date): array
{
    $r = [];
    foreach (q("SELECT branch_id, savings_product_id, SUM(accrued_interest) AS owed FROM savings_accounts WHERE tenant_id = ? AND accrued_interest <> 0 GROUP BY branch_id, savings_product_id ORDER BY branch_id, savings_product_id", [$t]) as $x) { $b = (int) $x['branch_id']; $p = (int) $x['savings_product_id']; $k = $b . ':' . gl_account($t, 'savings.interest_payable', $date, $b, $p); $r[$k]['owed'] = bcadd($r[$k]['owed'] ?? '0', $x['owed'], 10); }
    return $r;
}
/** Compares customer, loan, agent and cash records with the ledger. Returns [name, records, ledger, kind, ledger account] for each. */
function day_checks(int $t): array
{
    $sum = static fn(string $sql, array $p = []): string => bcadd((string) q($sql, [$t, ...$p])->fetchColumn(), '0', 4); $gl = static fn(array $keys, int $sign): string => bcmul(gl_balance($t, array_unique(array_merge(...array_map(static fn($k) => mapped_accounts($t, $k), $keys)))), (string) $sign, 4);
    $cash = array_map('intval', q('SELECT DISTINCT gl_account_id FROM cash_accounts WHERE tenant_id = ?', [$t])->fetchAll(PDO::FETCH_COLUMN)); $main = static fn(string $k): ?int => mapped_accounts($t, $k)[0] ?? null;
    return [
        ['Savings balances', $sum('SELECT COALESCE(SUM(ledger_balance),0) FROM savings_accounts WHERE tenant_id = ?'), $gl(['savings.control'], -1), 'savings', $main('savings.control')],
        ['Interest owed to savers', interest_owed($t), $gl(['savings.interest_payable'], -1), 'savings', $main('savings.interest_payable')],
        ['Susu balances', $sum('SELECT COALESCE(SUM(balance),0) FROM susu_accounts WHERE tenant_id = ?'), $gl(['susu.control'], -1), 'susu', $main('susu.control')],
        ['Fixed deposits', $sum("SELECT COALESCE(SUM(principal),0) FROM fixed_deposits WHERE tenant_id = ? AND status IN ('active','matured')"), $gl(['fixed_deposit.control'], -1), 'fixed_deposit', $main('fixed_deposit.control')],
        ['Interest owed on fixed deposits', $sum("SELECT COALESCE(SUM(ROUND(accrued_interest, 2)),0) FROM fixed_deposits WHERE tenant_id = ? AND status IN ('active','matured')"), $gl(['fixed_deposit.interest_payable'], -1), 'fixed_deposit', $main('fixed_deposit.interest_payable')],
        ['Loan principal', $sum('SELECT COALESCE(SUM(principal_outstanding),0) FROM loans WHERE tenant_id = ?'), $gl(['loan.principal'], 1), 'loans', $main('loan.principal')],
        ['Loan interest receivable', $sum('SELECT COALESCE(SUM(accrued_interest),0) FROM loans WHERE tenant_id = ?'), $gl(['loan.interest_receivable'], 1), 'loans', $main('loan.interest_receivable')],
        ['Loan fees and penalties receivable', $sum('SELECT COALESCE(SUM(fees_outstanding + penalty_outstanding),0) FROM loans WHERE tenant_id = ?'), $gl(['loan.fees_receivable', 'loan.penalty_receivable'], 1), 'loans', $main('loan.fees_receivable')],
        ['Agent wallets', $sum('SELECT COALESCE(SUM(balance),0) FROM agent_wallets WHERE tenant_id = ?'), $gl(['agent.wallet', 'agent.receivable'], -1), 'agent', $main('agent.wallet')],
        ['Commission owed to agents', $sum("SELECT (SELECT COALESCE(SUM(IF(reversal_of_id IS NULL, commission_amount, -commission_amount)),0) FROM agent_commissions WHERE tenant_id = ?) - (SELECT COALESCE(SUM(IF(reversal_of_id IS NULL, amount, -amount)),0) FROM agent_transactions WHERE tenant_id = ? AND txn_type = 'commission')", [$t]), $gl(['agent.commission_payable'], -1), 'agent', $main('agent.commission_payable')],
        ['Payments through providers', $sum("SELECT COALESCE(SUM(IF(p.direction = 'collection', p.amount - p.provider_fee, -p.amount - p.provider_fee)),0) FROM payment_transactions p JOIN tenant_integrations i ON i.tenant_id = p.tenant_id AND i.id = p.integration_id JOIN payment_providers v ON v.id = i.provider_id AND v.code <> 'bank_manual' WHERE p.tenant_id = ? AND p.posted_at IS NOT NULL AND p.status <> 'reversed'"), $sum("SELECT COALESCE(SUM(l.debit - l.credit),0) FROM journal_lines l JOIN journal_entries j ON j.tenant_id = l.tenant_id AND j.id = l.journal_entry_id AND j.status = 'posted' AND j.source_type <> 'provider_settlement' WHERE l.tenant_id = ? AND l.subledger_type = 'provider'"), 'provider', $main('provider.settlement')],
        ['Cash in tills and vaults, and with collectors', $sum('SELECT COALESCE(SUM(balance),0) FROM cash_accounts WHERE tenant_id = ?'), gl_balance($t, $cash), 'cash', $cash[0] ?? $main('cash.vault')],
    ];
}

/**
 * Writes an entry made by hand and asks a second person to approve it. Returns the journal ID.
 * $h: branch, type, date, description, and optionally source. $lines as in post_journal(). $also lists control accounts that this entry may use.
 */
function submit_journal(int $t, array $day, array $h, array $lines, array $also = []): int
{
    $type = $h['type']; need(isset(HAND_ENTRIES[$type]), 'Choose the kind of entry.'); need(parse_date($h['date']) !== null && $h['date'] <= $day['business_date'], 'The entry date cannot be after the business date, ' . show_date($day['business_date']) . '.'); need($h['description'] !== '', 'Describe what the entry is for.');
    need(substr($h['date'], 0, 7) === substr($day['business_date'], 0, 7) || one('SELECT id FROM financial_periods WHERE tenant_id = ? AND start_date <= ? AND end_date >= ?', [$t, $h['date'], $h['date']]) !== null, 'No accounting period exists for ' . show_date($h['date']) . '. Add it on the Periods page first.');
    $hand = hand_accounts($t); $sum = '0'; need(count($lines) >= 2, 'An entry needs at least two lines.'); need(count($lines) <= 100, 'An entry can have at most 100 lines.');
    foreach ($lines as $l) { need(isset($hand[$l[1]]) || in_array($l[1], $also, true), 'Choose an account from the list on every line. Accounts that follow customer or cash records cannot be used by hand.'); need(bccomp($l[2], '0', 4) !== 0, 'Every line needs a debit or a credit.'); $sum = bcadd($sum, $l[2], 4); }
    need(bccomp($sum, '0', 4) === 0, 'Debits and credits differ by ' . money(ltrim($sum, '-'), $day['currency']) . '.');
    $id = post_journal($t, ['branch' => $h['branch'], 'date' => $h['date'], 'currency' => $day['currency'], 'source' => $h['source'] ?? 'journal', 'reference' => null, 'description' => $h['description'], 'type' => $type, 'wait' => true], $lines); $j = one('SELECT reference, (SELECT SUM(debit) FROM journal_lines WHERE tenant_id = e.tenant_id AND journal_entry_id = e.id) AS total FROM journal_entries e WHERE tenant_id = ? AND id = ?', [$t, $id]);
    request_approval($t, $h['branch'], 'journal.post', 'journal_entry', $id, bcadd($j['total'], '0', 4), $j['reference'] . ', ' . $h['description'], ['journal' => $id]); return $id;
}
/** Puts a waiting entry into the books. */
function post_waiting(int $t, array $day, int $id, int $approver): string
{
    $j = one("SELECT * FROM journal_entries WHERE tenant_id = ? AND id = ? AND status = 'pending_approval' FOR UPDATE", [$t, $id]); need($j !== null, 'This entry is no longer waiting.'); open_period($t, $j['entry_date'], $j['entry_type'] === 'adjustment');
    need(one('SELECT l.id FROM journal_lines l JOIN gl_accounts g ON g.tenant_id = l.tenant_id AND g.id = l.gl_account_id WHERE l.tenant_id = ? AND l.journal_entry_id = ? AND g.is_active = 0 LIMIT 1', [$t, $id]) === null, 'An account in this entry has been switched off.');
    q("UPDATE journal_entries SET status = 'posted', approved_by = ?, posted_by = ? WHERE tenant_id = ? AND id = ?", [$approver, $approver, $t, $id]); audit('journal.posted', 'success', ['branch_id' => $j['branch_id'], 'target_type' => 'journal_entry', 'target_id' => $id, 'after' => ['reference' => $j['reference'], 'type' => $j['entry_type'], 'date' => $j['entry_date']]]); return $j['reference'];
}
/** Why an entry cannot be reversed on the accounting pages, or null. */
function reversal_block(int $t, array $j): ?string
{
    if ($j['status'] !== 'posted') { return 'Only a posted entry can be reversed.'; } if ($j['reversal_of_id'] !== null) { return 'This entry is itself a reversal.'; } if ($j['entry_type'] === 'closing') { return 'A year-end closing entry stays as it is.'; }
    if (!isset(HAND_ENTRIES[$j['entry_type']])) { return 'This entry came from a transaction. Reverse the transaction itself, so that the customer or cash record changes too.'; }
    if (one('SELECT id FROM journal_entries WHERE tenant_id = ? AND reversal_of_id = ?', [$t, $j['id']]) !== null) { return 'This entry has already been reversed.'; }
    return one('SELECT l.id FROM journal_lines l JOIN gl_accounts g ON g.tenant_id = l.tenant_id AND g.id = l.gl_account_id WHERE l.tenant_id = ? AND l.journal_entry_id = ? AND g.is_active = 0 LIMIT 1', [$t, $j['id']]) !== null ? 'An account in this entry has been switched off. Switch it on first.' : null;
}

/** What stands in the way of closing a period, and what the accountant should look at: [blocks closing?, text]. */
function period_checks(int $t, array $p, string $today): array
{
    $r = [];
    if ($p['end_date'] >= $today) { $r[] = [true, 'The business date is still ' . show_date($today) . '. Close the business day of ' . show_date($p['end_date']) . ' first.']; }
    if (($x = one("SELECT name FROM financial_periods WHERE tenant_id = ? AND start_date < ? AND status <> 'closed' ORDER BY start_date LIMIT 1", [$t, $p['start_date']])) !== null) { $r[] = [true, $x['name'] . ' must be closed first.']; }
    if (($n = (int) q("SELECT COUNT(*) FROM journal_entries WHERE tenant_id = ? AND period_id = ? AND status IN ('draft','pending_approval')", [$t, $p['id']])->fetchColumn()) > 0) { $r[] = [true, $n === 1 ? 'One entry in this period still waits for approval.' : "$n entries in this period still wait for approval."]; }
    foreach (day_checks($t) as $c) { if (bccomp($c[1], $c[2], 4) !== 0) { $r[] = [true, $c[0] . ' do not agree with the ledger. Records: ' . money($c[1]) . ', ledger: ' . money($c[2]) . '.']; } }
    foreach (q("SELECT b.bank_name, b.account_number FROM bank_accounts b WHERE b.tenant_id = ? AND b.is_active = 1 AND NOT EXISTS (SELECT 1 FROM reconciliations r WHERE r.tenant_id = b.tenant_id AND r.bank_account_id = b.id AND r.status = 'approved' AND r.as_of_date >= ?) ORDER BY b.bank_name", [$t, $p['end_date']]) as $b) { $r[] = [false, $b['bank_name'] . ' ' . mask_account($b['account_number']) . ' has no approved reconciliation up to ' . show_date($p['end_date']) . '.']; }
    foreach (['cash.shortage' => 'Cash shortages', 'cash.overage' => 'Cash overages'] as $k => $l) { $v = gl_balance($t, mapped_accounts($t, $k)); if (bccomp($v, '0', 4) !== 0) { $r[] = [false, $l . ' of ' . money(ltrim($v, '-')) . ' have not been cleared.']; } }
    if (bccomp(gl_balance($t, mapped_accounts($t, 'loan.allowance')), '0', 4) > 0) { $r[] = [false, 'More loans have been written off than the loan loss allowance covers. Run the loan provisions.']; }
    if ((int) q("SELECT COUNT(*) FROM loans WHERE tenant_id = ? AND status IN ('active','in_arrears')", [$t])->fetchColumn() > 0 && one('SELECT id FROM loan_provisions WHERE tenant_id = ? AND financial_period_id = ? LIMIT 1', [$t, $p['id']]) === null) { $r[] = [false, 'Loan provisions have not been worked out in this period.']; }
    return $r;
}
/** Closes a period for good. Nothing can be posted in it afterwards. */
function close_period(int $t, array $p, string $today): void
{
    foreach (period_checks($t, $p, $today) as [$stop, $why]) { need(!$stop, $why); } need($p['status'] === 'closing', 'Stop ordinary entries first, then close.');
    q("UPDATE financial_periods SET status = 'closed', closed_by = ?, closed_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND id = ?", [$GLOBALS['kudixAccount']['id'], $t, $p['id']]); audit('period.closed', 'success', ['target_type' => 'financial_period', 'target_id' => $p['id'], 'after' => ['name' => $p['name'], 'end' => $p['end_date']]]);
}
/** Income and expense accounts brought to zero in each branch, with the result carried to retained earnings. Returns journal lines. */
function year_end_lines(int $t, string $end): array
{
    $lines = []; $result = [];
    foreach (q("SELECT l.branch_id, l.gl_account_id, SUM(l.debit - l.credit) AS net FROM journal_lines l JOIN journal_entries j ON j.tenant_id = l.tenant_id AND j.id = l.journal_entry_id AND j.status = 'posted' AND j.entry_date <= ? JOIN gl_accounts g ON g.tenant_id = l.tenant_id AND g.id = l.gl_account_id AND g.account_type IN ('income','expense') WHERE l.tenant_id = ? GROUP BY l.branch_id, l.gl_account_id HAVING net <> 0 ORDER BY l.branch_id, l.gl_account_id", [$end, $t]) as $x) { $b = (int) $x['branch_id']; $lines[] = [$b, (int) $x['gl_account_id'], bcmul($x['net'], '-1', 4), null, null, null]; $result[$b] = bcadd($result[$b] ?? '0', $x['net'], 4); }
    foreach ($result as $b => $n) { if (bccomp($n, '0', 4) !== 0) { $lines[] = [$b, gl_account($t, 'equity.retained_earnings', $end, $b), $n, null, null, null]; } } return $lines;
}
/** Year-end closing: posts the closing entry on the last day of the period and closes the period. */
function close_year(int $t, array $day, int $period, int $maker, int $approver): string
{
    $p = one('SELECT * FROM financial_periods WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $period]); need($p !== null && $p['status'] === 'closing', 'This period is no longer being closed.'); foreach (period_checks($t, $p, $day['business_date']) as [$stop, $why]) { need(!$stop, $why); }
    $lines = year_end_lines($t, $p['end_date']); need($lines !== [], 'There is no income or expense to close.'); foreach ($lines as $l) { need((bool) q('SELECT is_active FROM gl_accounts WHERE tenant_id = ? AND id = ?', [$t, $l[1]])->fetchColumn(), 'An income or expense account with a balance is switched off. Switch it on first.'); }
    $j = post_journal($t, ['branch' => (int) q('SELECT id FROM branches WHERE tenant_id = ? ORDER BY is_head_office DESC, id LIMIT 1', [$t])->fetchColumn(), 'date' => $p['end_date'], 'currency' => $day['currency'], 'source' => 'year_end', 'reference' => 'YE-' . str_replace('-', '', $p['end_date']), 'description' => 'Financial year closed on ' . $p['end_date'], 'type' => 'closing', 'maker' => $maker, 'approver' => $approver], $lines); close_period($t, $p, $day['business_date']); return (string) q('SELECT reference FROM journal_entries WHERE tenant_id = ? AND id = ?', [$t, $j])->fetchColumn();
}
/** First day of the financial year that holds a date: the day after the last year-end closing, or the first day in the books. */
function year_start(int $t, string $date): string
{
    $last = q("SELECT MAX(entry_date) FROM journal_entries WHERE tenant_id = ? AND entry_type = 'closing' AND status = 'posted' AND entry_date < ?", [$t, $date])->fetchColumn(); if ($last) { return (new DateTimeImmutable($last))->modify('+1 day')->format('Y-m-d'); }
    return (string) (q('SELECT MIN(start_date) FROM financial_periods WHERE tenant_id = ?', [$t])->fetchColumn() ?: substr($date, 0, 8) . '01');
}

/** Loan classes in force on a date, from the fewest days late to the most. */
function provision_rules(int $t, string $date): array { return q('SELECT * FROM loan_provision_rules WHERE tenant_id = ? AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) ORDER BY min_days_overdue', [$t, $date, $date])->fetchAll(); }
/**
 * Works out the allowance for each loan: principal still owed x the rate of its class. The ledger then needs only the change.
 * A finished or written-off loan needs no allowance, so what is left on it is taken back or, when the write-off was larger, charged.
 */
function provision_plan(int $t, string $date): array
{
    $rules = provision_rules($t, $date); if ($rules === []) { return []; } $r = [];
    foreach (q("SELECT l.id, l.loan_number, l.branch_id, l.customer_id, l.loan_product_id, l.status, l.days_overdue, l.principal_outstanding, c.display_name, COALESCE(h.held,0) AS held FROM loans l JOIN customers c ON c.tenant_id = l.tenant_id AND c.id = l.customer_id LEFT JOIN (SELECT x.subledger_id, SUM(x.credit - x.debit) AS held FROM journal_lines x JOIN journal_entries j ON j.tenant_id = x.tenant_id AND j.id = x.journal_entry_id AND j.status = 'posted' WHERE x.tenant_id = ? AND x.subledger_type = 'loan_allowance' GROUP BY x.subledger_id) h ON h.subledger_id = l.id WHERE l.tenant_id = ? AND (l.status IN ('active','in_arrears') OR COALESCE(h.held,0) <> 0) ORDER BY l.id", [$t, $t]) as $l) {
        $live = in_array($l['status'], ['active', 'in_arrears'], true); $c = null; foreach ($rules as $x) { if ((int) $l['days_overdue'] >= (int) $x['min_days_overdue']) { $c = $x; } }
        $need = $live ? money_round(bcdiv(bcmul($l['principal_outstanding'], (string) $c['provision_rate'], 12), '100', 12), 2) : '0.0000'; $r[] = $l + ['live' => $live, 'class' => $live ? $c['classification'] : ($l['status'] === 'written_off' ? 'Written off' : 'Finished'), 'rate' => $live ? $c['provision_rate'] : '0', 'need' => $need, 'change' => bcsub($need, $l['held'], 4)];
    }
    return $r;
}
/** Posts the change in the allowance and keeps the class and figures of every loan. */
function post_provisions(int $t, array $day, string $total, int $maker, int $approver): string
{
    $date = $day['business_date']; q('SELECT id FROM loans WHERE tenant_id = ? ORDER BY id FOR UPDATE', [$t])->fetchAll(); $plan = provision_plan($t, $date); $lines = []; $cost = []; $sum = '0'; foreach ($plan as $x) { $sum = bcadd($sum, $x['change'], 4); }
    need($plan !== [] && bccomp($sum, $total, 4) === 0, 'The loans have changed since this was prepared. Prepare the provisions again.'); $period = open_period($t, $date); $run = 1 + (int) q('SELECT COALESCE(MAX(run_number),0) FROM loan_provisions WHERE tenant_id = ? AND financial_period_id = ?', [$t, $period])->fetchColumn();
    foreach ($plan as $x) { if (bccomp($x['change'], '0', 4) === 0) { continue; } $b = (int) $x['branch_id']; $p = (int) $x['loan_product_id']; $lines[] = [$b, gl_account($t, 'loan.allowance', $date, $b, $p), bcmul($x['change'], '-1', 4), (int) $x['customer_id'], 'loan_allowance', (int) $x['id']]; $k = $b . ':' . gl_account($t, 'loan.impairment_expense', $date, $b, $p); $cost[$k] = bcadd($cost[$k] ?? '0', $x['change'], 4); }
    foreach ($cost as $k => $v) { [$b, $gl] = array_map('intval', explode(':', $k)); $lines[] = [$b, $gl, $v, null, null, null]; } $ref = 'LV-' . str_replace('-', '', $date) . '-' . $run;
    $j = $lines === [] ? null : post_journal($t, ['branch' => (int) q('SELECT id FROM branches WHERE tenant_id = ? ORDER BY is_head_office DESC, id LIMIT 1', [$t])->fetchColumn(), 'date' => $date, 'currency' => $day['currency'], 'source' => 'loan_provision', 'reference' => $ref, 'description' => 'Loan loss provisions on ' . $date, 'maker' => $maker, 'approver' => $approver], $lines);
    foreach ($plan as $x) { q('INSERT INTO loan_provisions (tenant_id, loan_id, financial_period_id, run_number, classification, days_overdue, exposure, provision_rate, provision_amount, journal_entry_id) VALUES (?,?,?,?,?,?,?,?,?,?)', [$t, $x['id'], $period, $run, $x['class'], $x['days_overdue'], $x['principal_outstanding'], $x['rate'], $x['need'], $j]); }
    audit('loan_provisions.posted', 'success', ['target_type' => 'financial_period', 'target_id' => $period, 'after' => ['run' => $run, 'change' => $sum, 'loans' => count($plan)]]); return $ref;
}

/** Adds to or takes from the interest a savings account has earned but not yet received. */
function correct_interest(int $t, array $day, int $account, string $amount, string $reason, int $maker, int $approver): string
{
    $a = lock_accounts($t, [$account])[$account]; need(in_array($a['status'], ['active', 'dormant', 'frozen'], true), 'This account is ' . $a['status'] . '.'); $new = bcadd($a['accrued_interest'], $amount, 10); need(bccomp($new, '0', 10) >= 0, 'The account has only ' . money($a['accrued_interest'], $day['currency']) . ' of unpaid interest. Interest already paid in is corrected with a charge or a reversal.');
    foreach ([$maker, $approver] as $who) { need(!is_own_customer($t, $who, (int) $a['customer_id']), 'Staff cannot correct their own account.'); } $b = (int) $a['branch_id']; $p = (int) $a['savings_product_id']; $date = $day['business_date']; $ref = tenant_number($t, 'receipt_ic', 'IC-'); $no = bcmul($amount, '-1', 4);
    // The ledger holds the rounded total of the branch, so the change is the difference between the rounded totals before and after.
    $gl = gl_account($t, 'savings.interest_payable', $date, $b, $p); $was = interest_groups($t, $date)["$b:$gl"]['owed'] ?? '0'; $gap = bcsub(money_round(bcadd($was, $amount, 10), 2), money_round($was, 2), 4); $j = post_journal($t, ['branch' => $b, 'date' => $date, 'currency' => $day['currency'], 'source' => 'savings_interest', 'reference' => $ref, 'description' => 'Interest correction ' . $a['account_number'], 'maker' => $maker, 'approver' => $approver], [[$b, gl_account($t, 'savings.interest_expense', $date, $b, $p), $gap, null, null, null, mb_substr($reason, 0, 255)], [$b, $gl, bcmul($gap, '-1', 4), (int) $a['customer_id'], 'savings_interest', $account]]);
    q('UPDATE savings_accounts SET accrued_interest = ? WHERE tenant_id = ? AND id = ?', [$new, $t, $account]); savings_event($t, $account, 'interest_corrected', $a['status'], $a['status'], mb_substr($ref . ': ' . (str_starts_with($no, '-') ? '+' : '-') . money(ltrim($amount, '-')) . ', ' . $reason, 0, 500)); audit('savings_interest.corrected', 'success', ['branch_id' => $b, 'target_type' => 'savings_account', 'target_id' => $account, 'reason' => $reason, 'before' => ['accrued' => $a['accrued_interest']], 'after' => ['accrued' => $new, 'journal' => $j, 'reference' => $ref]]); return $ref;
}
/** Cash that a collector has lost completely. It leaves the collector's balance and waits as a shortage. */
function lose_collector_cash(int $t, array $day, int $cash, string $amount, string $reason, int $maker, int $approver, int $request): string
{
    $c = lock_cash($t, $cash); need($c['cash_type'] === 'collector' && bccomp($c['balance'], $amount, 4) === 0, 'The collector\'s balance has changed. Ask again.'); need(!in_array((int) $c['custodian_user_id'], [$maker, $approver], true), 'You cannot decide about your own cash.'); need(waiting_remittance($t, $cash) === null, 'A cash handover of this collector is waiting. Finish or cancel it first.'); $b = (int) $c['branch_id']; $ref = tenant_number($t, 'receipt_cl', 'CL-');
    $j = post_journal($t, ['branch' => $b, 'date' => $day['business_date'], 'currency' => $day['currency'], 'source' => 'cash', 'reference' => $ref, 'description' => 'Collection cash lost, ' . $c['name'], 'maker' => $maker, 'approver' => $approver], [[$b, gl_account($t, 'cash.shortage', $day['business_date'], $b), $amount, null, 'approval_request', $request], [$b, (int) $c['gl_account_id'], bcmul($amount, '-1', 4), null, 'cash_account', $cash]]);
    move_cash($t, $c, null, 'out', $amount, ['journal' => $j, 'date' => $day['business_date'], 'type' => 'shortage', 'source' => 'approval_request', 'reference' => $ref, 'notes' => mb_substr($reason, 0, 500), 'maker' => $maker, 'approver' => $approver]); audit('collector_cash.lost', 'success', ['branch_id' => $b, 'target_type' => 'cash_account', 'target_id' => $cash, 'reason' => $reason, 'after' => ['amount' => $amount, 'reference' => $ref]]); return $ref;
}

/** The branches a report covers: [condition on l.branch_id, values, branches to choose from, chosen branch or 0]. */
function report_branches(int $t, string $scope): array
{
    if ($scope === 'own') { $scope = 'branch'; } [$w, $p] = branch_filter($scope, 'id'); $list = array_column(q("SELECT id, name FROM branches WHERE tenant_id = ? AND $w ORDER BY is_head_office DESC, name", [$t, ...$p])->fetchAll(), 'name', 'id'); $id = (int) input('branch', 20, $_GET); if (count($list) === 1) { $id = (int) array_key_first($list); }
    return isset($list[$id]) ? ['l.branch_id = ?', [$id], $list, $id] : [...branch_filter($scope, 'l.branch_id'), $list, 0];
}
function branch_choice(array $list, int $id): string { return count($list) > 1 ? choice('branch', 'Branch', ['' => 'All branches'] + $list, $id ?: '') : ''; }
/** The debit and credit lines of a journal as a table. */
function journal_table(int $t, int $id): string
{
    $rows = q('SELECT l.*, g.code, g.name, b.name AS branch FROM journal_lines l JOIN gl_accounts g ON g.tenant_id = l.tenant_id AND g.id = l.gl_account_id JOIN branches b ON b.tenant_id = l.tenant_id AND b.id = l.branch_id WHERE l.tenant_id = ? AND l.journal_entry_id = ? ORDER BY l.line_no', [$t, $id])->fetchAll(); $d = $c = '0'; $many = count(array_unique(array_column($rows, 'branch_id'))) > 1; $h = '';
    foreach ($rows as $l) { $d = bcadd($d, $l['debit'], 4); $c = bcadd($c, $l['credit'], 4); $n = e($l['code'] . ' ' . $l['name']); $h .= '<tr><td>' . (can('journals.view') ? '<a href="ledger.php?id=' . $l['gl_account_id'] . '">' . $n . '</a>' : $n) . ($l['narration'] !== null ? '<br><small>' . e($l['narration']) . '</small>' : '') . '</td>' . ($many ? '<td>' . e($l['branch']) . '</td>' : '') . '<td class="k-num">' . (bccomp($l['debit'], '0', 4) > 0 ? e(money($l['debit'])) : '') . '</td><td class="k-num">' . (bccomp($l['credit'], '0', 4) > 0 ? e(money($l['credit'])) : '') . '</td></tr>'; }
    return '<div class="table-responsive"><table class="table"><thead><tr><th>Account</th>' . ($many ? '<th>Branch</th>' : '') . '<th class="k-num">Debit</th><th class="k-num">Credit</th></tr></thead><tbody>' . $h . '</tbody><tfoot><tr><th' . ($many ? ' colspan="2"' : '') . '>Total</th><th class="k-num">' . e(money($d)) . '</th><th class="k-num">' . e(money($c)) . '</th></tr></tfoot></table></div>';
}
/** Notes an export and sends the file. */
function export_csv(int $t, string $code, array $filters, array $about, array $head, array $rows): never
{
    global $db; $me = $GLOBALS['kudixAccount']; $db->beginTransaction(); q('INSERT INTO export_logs (tenant_id, user_id, report_code, format, filters, row_count, ip_address) VALUES (?,?,?,?,?,?,?)', [$t, $me['id'], $code, 'xlsx', json_encode($filters), count($rows), client_ip()]); audit($code . '.exported', 'success', ['target_type' => 'report', 'target_id' => $code, 'after' => $filters]); $db->commit();
    send_excel(str_replace('_', '-', $code), [$me['tenant_name'], ...$about], $head, $rows);
}

// Agency banking: agents' wallets, services, limits, commission, settlement and reversals.
//
//  * An agent works from a wallet. Taking a customer's cash lowers the wallet; paying a customer raises it.
//    The institution's own cash moves only when the agent settles with a branch or a bank.
//  * A wallet may go below zero only as far as the agent's credit limit. The part below zero is money the agent owes.
//  * A service is offered only while a commission rule exists for it, even when the commission is zero.
//  * Customers cannot yet prove their presence to KUDIX, so staff approve every withdrawal at an agent.
//  * Lock order: business day, till, agent wallet, susu account, savings accounts, loans, number series.

const AGENT_SERVICES = ['deposit' => 'Savings deposit', 'withdrawal' => 'Savings withdrawal', 'loan_repayment' => 'Loan repayment', 'susu_collection' => 'Susu contribution'];
const AGENT_ENTRIES = AGENT_SERVICES + ['wallet_funding' => 'Paid in by the agent', 'wallet_withdrawal' => 'Paid out to the agent', 'commission' => 'Commission'];

/** The agent record of the signed-in person, or null. */
function my_agent(int $t): ?array { return one('SELECT g.*, w.balance, w.credit_limit, b.name AS branch FROM agents g JOIN branches b ON b.tenant_id = g.tenant_id AND b.id = g.branch_id LEFT JOIN agent_wallets w ON w.tenant_id = g.tenant_id AND w.agent_id = g.id WHERE g.tenant_id = ? AND g.user_id = ?', [$t, $GLOBALS['kudixAccount']['id']]); }
/** Locks an agent's wallet and returns the agent with it. */
function lock_agent(int $t, int $id): array { $w = one('SELECT * FROM agent_wallets WHERE tenant_id = ? AND agent_id = ? FOR UPDATE', [$t, $id]); need($w !== null, 'That agent has not been approved yet.'); return one('SELECT * FROM agents WHERE tenant_id = ? AND id = ?', [$t, $id]) + ['wallet' => $w]; }
/** The commission rule in force: the agent's own rule first, then the general one. */
function agent_rule(int $t, int $agent, string $service, string $date): ?array { return one('SELECT * FROM agent_commission_rules WHERE tenant_id = ? AND service_type = ? AND (agent_id = ? OR agent_id IS NULL) AND is_active = 1 AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) ORDER BY agent_id IS NULL, effective_from DESC, id DESC LIMIT 1', [$t, $service, $agent, $date, $date]); }
function rule_commission(array $r, string $amount, int $dec): string
{
    if ($r['calculation'] === 'tiered') { $v = '0'; foreach (json_decode((string) $r['tiers'], true) as [$to, $c]) { $v = $c; if ($to !== null && bccomp($amount, (string) $to, 4) <= 0) { break; } } return bcadd((string) $v, '0', 4); }
    if ($r['calculation'] === 'fixed') { return bcadd($r['amount'], '0', 4); }
    $v = bcdiv(bcmul($amount, (string) $r['rate'], 12), '100', 12); if ($r['min_commission'] !== null && bccomp($v, $r['min_commission'], 12) < 0) { $v = $r['min_commission']; } if ($r['max_commission'] !== null && bccomp($v, $r['max_commission'], 12) > 0) { $v = $r['max_commission']; } return money_round($v, $dec);
}
function show_rule(array $r, string $cur): string
{
    if ($r['calculation'] === 'fixed') { return money($r['amount'], $cur) . ' each'; } if ($r['calculation'] === 'tiered') { $o = []; foreach (json_decode((string) $r['tiers'], true) as [$to, $c]) { $o[] = ($to === null ? 'above that' : 'up to ' . money($to)) . ': ' . money($c); } return implode(', ', $o); }
    return (float) $r['rate'] . '%' . ($r['min_commission'] !== null ? ', at least ' . money($r['min_commission']) : '') . ($r['max_commission'] !== null ? ', at most ' . money($r['max_commission']) : '');
}
/** Commission earned and not yet paid. */
function commission_owed(int $t, int $agent): string { return (string) q("SELECT (SELECT COALESCE(SUM(IF(reversal_of_id IS NULL, commission_amount, -commission_amount)),0) FROM agent_commissions WHERE tenant_id = ? AND agent_id = ?) - (SELECT COALESCE(SUM(IF(reversal_of_id IS NULL, amount, -amount)),0) FROM agent_transactions WHERE tenant_id = ? AND agent_id = ? AND txn_type = 'commission' AND status IN ('posted','reversed'))", [$t, $agent, $t, $agent])->fetchColumn(); }
/** What an agent has handled for customers on a date. */
function agent_used(int $t, int $agent, string $date): string { return (string) q("SELECT COALESCE(SUM(amount),0) FROM agent_transactions WHERE tenant_id = ? AND agent_id = ? AND txn_date = ? AND status = 'posted' AND reversal_of_id IS NULL AND txn_type IN ('deposit','withdrawal','loan_repayment','susu_collection')", [$t, $agent, $date])->fetchColumn(); }

/** Ledger lines for a change of balance: money held for the agent, and money the agent owes, are separate accounts. */
function wallet_lines(int $t, array $a, string $new, string $date): array
{
    $old = $a['wallet']['balance']; $up = static fn(string $v): string => bccomp($v, '0', 4) > 0 ? bcadd($v, '0', 4) : '0.0000'; $minus = static fn(string $v): string => bcmul($v, '-1', 4); $b = (int) $a['branch_id']; $id = (int) $a['id']; $r = [];
    $held = bcsub($up($new), $up($old), 4); $owes = bcsub($up($minus($new)), $up($minus($old)), 4); if (bccomp($held, '0', 4) !== 0) { $r[] = [$b, (int) $a['wallet']['gl_account_id'], $minus($held), null, 'agent_wallet', $id]; } if (bccomp($owes, '0', 4) !== 0) { $r[] = [$b, gl_account($t, 'agent.receivable', $date, $b), $owes, null, 'agent_receivable', $id]; } return $r;
}
/** Records one wallet entry and saves the new balance. $x: journal, date, type, reference, customer, savings, maker, approver, reversal_of, reason, notes. */
function move_wallet(int $t, array &$a, string $direction, string $amount, array $x): int
{
    $w = $a['wallet']; $new = $direction === 'credit' ? bcadd($w['balance'], $amount, 4) : bcsub($w['balance'], $amount, 4); need(bccomp(bcadd($new, $w['credit_limit'], 4), '0', 4) >= 0, 'The agent\'s wallet does not hold enough.'); $me = $GLOBALS['kudixAccount']['id'] ?? null;
    q("INSERT INTO agent_transactions (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, agent_id, agent_wallet_id, txn_type, direction, customer_id, savings_account_id, balance_after) VALUES (?,?,?,?,?,?, 'posted', 'agent', ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [$t, $a['branch_id'], $x['reference'], $x['date'], $w['currency'], $amount, $x['journal'], $x['reversal_of'] ?? null, $x['reason'] ?? null, $x['maker'] ?? $me, $x['approver'] ?? null, isset($x['approver']) ? gmdate('Y-m-d H:i:s') : null, $me, $x['notes'] ?? null, $a['id'], $w['id'], $x['type'], $direction, $x['customer'] ?? null, $x['savings'] ?? null, $new]); $id = (int) $GLOBALS['db']->lastInsertId();
    if (isset($x['reversal_of'])) { q("UPDATE agent_transactions SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $x['reversal_of']]); } q('UPDATE agent_wallets SET balance = ? WHERE tenant_id = ? AND id = ?', [$new, $t, $w['id']]); $a['wallet']['balance'] = $new; return $id;
}
/** Everything that must hold before an agent serves a customer. Returns the commission rule. */
function check_agent(int $t, array $day, array $a, string $service, string $amount): array
{
    $cur = $day['currency']; need(isset(AGENT_SERVICES[$service]), 'Choose a service.'); need($a['status'] === 'active', 'This agent is ' . $a['status'] . '.'); need_open_branch($t, (int) $a['branch_id']); $r = agent_rule($t, (int) $a['id'], $service, $day['business_date']); need($r !== null, 'Agents do not offer this service.'); need(bccomp($amount, '0', 4) > 0, 'Enter an amount greater than zero.');
    need($a['transaction_limit'] !== null && bccomp($amount, $a['transaction_limit'], 4) <= 0, 'The limit for one transaction is ' . money($a['transaction_limit'] ?? '0', $cur) . '.'); $used = agent_used($t, (int) $a['id'], $day['business_date']); need(bccomp(bcadd($used, $amount, 4), $a['daily_limit'] ?? '0', 4) <= 0, 'The daily limit is ' . money($a['daily_limit'] ?? '0', $cur) . '. ' . money($used, $cur) . ' has been used today.');
    if ($service !== 'withdrawal') { $free = bcadd($a['wallet']['balance'], $a['wallet']['credit_limit'], 4); need(bccomp($free, $amount, 4) >= 0, 'The wallet can cover only ' . money($free, $cur) . '. Pay cash into the wallet at the branch first.'); }
    return $r;
}
/** Finds what a customer's number refers to. Returns [record ID, customer ID, branch ID, name, detail for the agent] or null. */
function agent_target(int $t, string $service, string $number): ?array
{
    $number = preg_replace('/\D/', '', $number); if ($number === '') { return null; }
    if ($service === 'loan_repayment') { $l = one("SELECT l.*, c.display_name FROM loans l JOIN customers c ON c.tenant_id = l.tenant_id AND c.id = l.customer_id WHERE l.tenant_id = ? AND l.loan_number = ? AND l.status IN ('active','in_arrears')", [$t, $number]); return $l === null ? null : [(int) $l['id'], (int) $l['customer_id'], (int) $l['branch_id'], $l['display_name'], null]; }
    if ($service === 'susu_collection') { $s = one("SELECT a.*, c.display_name FROM susu_accounts a JOIN customers c ON c.tenant_id = a.tenant_id AND c.id = a.customer_id WHERE a.tenant_id = ? AND a.account_number = ? AND a.status = 'active'", [$t, $number]); return $s === null ? null : [(int) $s['id'], (int) $s['customer_id'], (int) $s['branch_id'], $s['display_name'], $s['contribution_amount']]; }
    $s = one("SELECT * FROM savings_accounts WHERE tenant_id = ? AND account_number = ? AND status IN ('active','dormant') AND savings_product_id NOT IN (SELECT z.id FROM savings_products z WHERE z.is_guarantee_fund = 1)", [$t, $number]); return $s === null ? null : [(int) $s['id'], (int) $s['customer_id'], (int) $s['branch_id'], $s['account_name'], $s['signing_rule']];
}
/**
 * Serves a customer at an agent. $r: service, id (account or loan), amount, times (susu), note. A withdrawal needs its approved request.
 * The customer's receipt, the wallet entry and the commission share one journal. Returns the receipt number.
 */
function serve_customer(int $t, array $day, int $agent, array $r, ?int $request = null): string
{
    $a = lock_agent($t, $agent); $me = (int) $GLOBALS['kudixAccount']['id']; $date = $day['business_date']; $dec = (int) $day['currency_decimals']; $service = $r['service']; $amount = $r['amount']; $b = (int) $a['branch_id']; $id = (int) $r['id']; $rule = check_agent($t, $day, $a, $service, $amount); need($service !== 'withdrawal' || $request !== null, 'A withdrawal needs approval first.');
    $fee = rule_commission($rule, $amount, $dec); $in = $service !== 'withdrawal'; $lines = wallet_lines($t, $a, $in ? bcsub($a['wallet']['balance'], $amount, 4) : bcadd($a['wallet']['balance'], $amount, 4), $date);
    if (bccomp($fee, '0', 4) > 0) { $lines[] = [$b, gl_account($t, 'agent.commission_expense', $date, $b), $fee, null, null, null]; $lines[] = [$b, gl_account($t, 'agent.commission_payable', $date, $b), bcmul($fee, '-1', 4), null, 'agent_commission', $agent]; }
    $safe = static function (int $customer, int $branch) use ($t, $me, $a, $b, $day): void { need(!is_own_customer($t, $me, $customer) && (int) $a['customer_id'] !== $customer, 'Agents cannot serve themselves.'); need($day['allow_interbranch'] || $branch === $b, 'Your institution allows transactions only at the customer\'s own branch.'); }; $note = 'At agent ' . $a['agent_code'] . ' ' . $a['business_name'] . (($r['note'] ?? '') !== '' ? '. ' . $r['note'] : ''); $approver = null; $maker = $me;
    if ($service === 'deposit') { $x = lock_accounts($t, [$id]); $s = $x[$id]; $safe((int) $s['customer_id'], (int) $s['branch_id']); check_paying_in($t, $s, $amount); $ref = post_receipt($t, $day, $x, [[$id, 'deposit', 'credit', $amount, null]], null, ['prefix' => 'DP', 'branch' => $b, 'channel' => 'agent', 'notes' => $note, 'lines' => $lines]); $customer = (int) $s['customer_id']; $table = 'savings_transactions'; }
    elseif ($service === 'withdrawal') {
        $x = lock_accounts($t, [$id]); $s = $x[$id]; $safe((int) $s['customer_id'], (int) $s['branch_id']); check_agent_withdrawal($t, $day, $s, $amount); $legs = [[$id, 'withdrawal', 'debit', $amount, null]]; foreach (fees_due($t, (int) $s['savings_product_id'], 'withdrawal', $date, $amount, $dec) as $f) { $legs[] = [$id, 'fee', 'debit', $f['amount'], $f]; }
        request_done($t, $request); $approver = approver_of($t, $request); $ref = post_receipt($t, $day, $x, $legs, null, ['prefix' => 'WD', 'branch' => $b, 'channel' => 'agent', 'notes' => $note, 'approver' => $approver, 'lines' => $lines]); $customer = (int) $s['customer_id']; $table = 'savings_transactions';
    } elseif ($service === 'loan_repayment') { $l = one('SELECT customer_id, branch_id FROM loans WHERE tenant_id = ? AND id = ?', [$t, $id]); $safe((int) $l['customer_id'], (int) $l['branch_id']); $ref = post_repayment($t, $day, ['loan' => $id, 'amount' => $amount, 'method' => 'agent', 'note' => $note, 'lines' => $lines], null, $b, $me, null); $customer = (int) $l['customer_id']; $table = 'loan_repayments'; }
    else { $s = one('SELECT * FROM susu_accounts WHERE tenant_id = ? AND id = ?', [$t, $id]); $safe((int) $s['customer_id'], (int) $s['branch_id']); need(bccomp(bcmul($s['contribution_amount'], (string) $r['times'], 4), $amount, 4) === 0, 'The contribution has changed. Look the customer up again.'); $ref = post_collection($t, $day, $id, (int) $r['times'], 'receipt', $note, ['branch' => $b, 'lines' => $lines]); $customer = (int) $s['customer_id']; $table = 'susu_collections'; }
    $j = (int) q("SELECT journal_entry_id FROM $table WHERE tenant_id = ? AND reference = ?", [$t, $ref])->fetchColumn(); $row = move_wallet($t, $a, $in ? 'debit' : 'credit', $amount, ['journal' => $j, 'date' => $date, 'type' => $service, 'reference' => $ref, 'customer' => $customer, 'savings' => $table === 'savings_transactions' ? $id : null, 'maker' => $maker, 'approver' => $approver, 'notes' => ($r['note'] ?? '') ?: null]);
    q('INSERT INTO agent_commissions (tenant_id, agent_id, agent_transaction_id, commission_rule_id, base_amount, commission_amount, earned_on, journal_entry_id) VALUES (?,?,?,?,?,?,?,?)', [$t, $agent, $row, $rule['id'], $amount, $fee, $date, $j]); audit('agent.' . $service, 'success', ['branch_id' => $b, 'target_type' => 'agent', 'target_id' => $agent, 'after' => ['receipt' => $ref, 'amount' => $amount, 'commission' => $fee]]); return $ref;
}
/** Rules for a withdrawal at an agent, checked when it is asked for and again when it is paid. */
function check_agent_withdrawal(int $t, array $day, array $s, string $amount): void
{
    need($s['signing_rule'] === 'single', 'Accounts with several signatories are paid only at a branch.'); check_paying_out($t, $s, $amount, $day['business_date']); $all = $amount; foreach (fees_due($t, (int) $s['savings_product_id'], 'withdrawal', $day['business_date'], $amount, (int) $day['currency_decimals']) as $f) { $all = bcadd($all, $f['amount'], 4); } need(bccomp(available($s), $all, 4) >= 0, 'The account does not have enough available.');
}
/** Takes the agent's part of a reversed customer receipt back: the wallet entry and its commission. Call after the receipt is reversed, with the wallet already locked. */
function undo_agent(int $t, array $day, ?array $a, string $ref, string $new, string $reason, int $maker, int $approver): void
{
    if ($a === null) { return; } $r = one('SELECT * FROM agent_transactions WHERE tenant_id = ? AND reference = ?', [$t, $ref]); $j = (int) q('SELECT id FROM journal_entries WHERE tenant_id = ? AND reversal_of_id = ?', [$t, $r['journal_entry_id']])->fetchColumn(); $date = $day['business_date']; $credit = $r['direction'] === 'debit'; $to = $credit ? bcadd($a['wallet']['balance'], $r['amount'], 4) : bcsub($a['wallet']['balance'], $r['amount'], 4);
    // The mirrored journal used the balances of that day. Correct the split between money held and money owed when it differs now.
    $gap = []; foreach (wallet_lines($t, $a, $to, $date) as $l) { $gap[$l[4]] = [$l[1], $l[2]]; } foreach (q("SELECT subledger_type, gl_account_id, SUM(debit - credit) AS n FROM journal_lines WHERE tenant_id = ? AND journal_entry_id = ? AND subledger_type IN ('agent_wallet','agent_receivable') GROUP BY subledger_type, gl_account_id", [$t, $j]) as $l) { $gap[$l['subledger_type']] = [(int) $l['gl_account_id'], bcsub($gap[$l['subledger_type']][1] ?? '0', $l['n'], 4)]; }
    $fix = []; foreach ($gap as $k => [$gl, $n]) { if (bccomp($n, '0', 4) !== 0) { $fix[] = [(int) $a['branch_id'], $gl, $n, null, $k, (int) $a['id']]; } } if ($fix !== []) { post_journal($t, ['branch' => (int) $a['branch_id'], 'date' => $date, 'currency' => $day['currency'], 'source' => 'agent', 'reference' => $new, 'description' => 'Agent balance ' . $a['agent_code']], $fix); }
    $id = move_wallet($t, $a, $credit ? 'credit' : 'debit', $r['amount'], ['journal' => $j, 'date' => $date, 'type' => $r['txn_type'], 'reference' => $new, 'customer' => $r['customer_id'], 'savings' => $r['savings_account_id'], 'maker' => $maker, 'approver' => $approver, 'reversal_of' => (int) $r['id'], 'reason' => $reason, 'notes' => "Reversal of $ref"]);
    $c = one('SELECT * FROM agent_commissions WHERE tenant_id = ? AND agent_transaction_id = ?', [$t, $r['id']]); if ($c !== null) { q('INSERT INTO agent_commissions (tenant_id, agent_id, agent_transaction_id, commission_rule_id, base_amount, commission_amount, earned_on, journal_entry_id, reversal_of_id) VALUES (?,?,?,?,?,?,?,?,?)', [$t, $a['id'], $id, $c['commission_rule_id'], $c['base_amount'], $c['commission_amount'], $date, $j, $c['id']]); }
}
/** The agent behind a customer receipt, locked, or null when a branch served the customer. */
function agent_behind(int $t, string $ref): ?array { $id = q("SELECT agent_id FROM agent_transactions WHERE tenant_id = ? AND reference = ? AND reversal_of_id IS NULL", [$t, $ref])->fetchColumn(); return $id === false ? null : lock_agent($t, (int) $id); }

/** Settles with an agent. $r: agent, type (agent_pays or branch_pays), amount, method (cash or bank), note. Returns the receipt number. */
function settle_agent(int $t, array $day, array $r, ?array $till, int $maker, ?int $request): string
{
    $a = lock_agent($t, (int) $r['agent']); $pays = $r['type'] === 'agent_pays'; $n = $r['amount']; $date = $day['business_date']; $b = (int) $a['branch_id']; $me = (int) $GLOBALS['kudixAccount']['id']; $cur = $day['currency']; need((int) $a['user_id'] !== $me && (int) $a['user_id'] !== $maker, 'Agents settle with a member of staff.'); need($a['wallet']['status'] === 'active', 'This wallet is closed.'); need(bccomp($n, '0', 4) > 0, 'Enter an amount greater than zero.');
    need($pays || bccomp($a['wallet']['balance'], $n, 4) >= 0, 'The wallet holds only ' . money($a['wallet']['balance'], $cur) . '.'); if ($request !== null) { request_done($t, $request); } $approver = $request === null ? null : approver_of($t, $request); $ref = tenant_number($t, 'receipt_as', 'AS-'); $signed = $pays ? $n : bcmul($n, '-1', 4); $lines = wallet_lines($t, $a, bcadd($a['wallet']['balance'], $signed, 4), $date); $branch = $b;
    if ($r['method'] === 'cash') { need($till !== null, 'Open your till first.'); $branch = (int) $till['cash']['branch_id']; need($day['allow_interbranch'] || $branch === $b, 'Agents settle at their own branch.'); $lines[] = [$branch, (int) $till['cash']['gl_account_id'], $signed, null, 'cash_account', (int) $till['cash']['id']]; } else { $lines[] = [$b, gl_account($t, 'bank.default', $date, $b), $signed, null, null, null]; }
    $j = post_journal($t, ['branch' => $branch, 'date' => $date, 'currency' => $cur, 'source' => 'agent', 'reference' => $ref, 'description' => ($pays ? 'Paid in by agent ' : 'Paid to agent ') . $a['agent_code'] . ' ' . $a['business_name']], $lines); if ($r['method'] === 'cash') { move_cash($t, $till['cash'], $till['session'], $pays ? 'in' : 'out', $n, ['journal' => $j, 'date' => $date, 'type' => 'agent_settlement', 'source' => 'agent', 'reference' => $ref, 'maker' => $maker, 'approver' => $approver]); }
    move_wallet($t, $a, $pays ? 'credit' : 'debit', $n, ['journal' => $j, 'date' => $date, 'type' => $pays ? 'wallet_funding' : 'wallet_withdrawal', 'reference' => $ref, 'maker' => $maker, 'approver' => $approver, 'notes' => ($r['method'] === 'bank' ? 'Bank. ' : '') . ($r['note'] ?? '') ?: null]);
    $last = q("SELECT MAX(period_to) FROM agent_settlements WHERE tenant_id = ? AND agent_id = ? AND status = 'posted'", [$t, $a['id']])->fetchColumn(); $from = min($last ? (new DateTimeImmutable($last))->modify('+1 day')->format('Y-m-d') : substr((string) $a['approved_at'], 0, 10), $date); $earned = (string) q('SELECT COALESCE(SUM(IF(reversal_of_id IS NULL, commission_amount, -commission_amount)),0) FROM agent_commissions WHERE tenant_id = ? AND agent_id = ? AND earned_on BETWEEN ? AND ?', [$t, $a['id'], $from, $date])->fetchColumn();
    q("INSERT INTO agent_settlements (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, created_by, approved_by, approved_at, posted_by, notes, agent_id, period_from, period_to, settlement_type, commission_total) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?,?)", [$t, $b, $ref, $date, $cur, $n, $r['method'] === 'bank' ? 'bank' : 'branch', $j, $maker, $approver, $approver === null ? null : gmdate('Y-m-d H:i:s'), $me, ($r['note'] ?? '') ?: null, $a['id'], $from, $date, $r['type'], $earned]);
    audit('agent.settled', 'success', ['branch_id' => $b, 'target_type' => 'agent', 'target_id' => $a['id'], 'after' => ['receipt' => $ref, 'type' => $r['type'], 'amount' => $n, 'method' => $r['method'], 'journal' => $j]]); return $ref;
}
/** Moves earned commission into the wallet. */
function pay_commission(int $t, array $day, int $agent, string $amount, int $maker, int $approver): string
{
    $a = lock_agent($t, $agent); $date = $day['business_date']; $b = (int) $a['branch_id']; need((int) $a['user_id'] !== (int) $GLOBALS['kudixAccount']['id'], 'You cannot pay your own commission.'); need(bccomp($amount, '0', 4) > 0 && bccomp($amount, commission_owed($t, $agent), 4) <= 0, 'The commission has changed. Ask again with the present amount.'); $ref = tenant_number($t, 'receipt_ac', 'AC-');
    $j = post_journal($t, ['branch' => $b, 'date' => $date, 'currency' => $day['currency'], 'source' => 'agent', 'reference' => $ref, 'description' => 'Commission paid to agent ' . $a['agent_code'] . ' ' . $a['business_name']], [[$b, gl_account($t, 'agent.commission_payable', $date, $b), $amount, null, 'agent_commission', $agent], ...wallet_lines($t, $a, bcadd($a['wallet']['balance'], $amount, 4), $date)]);
    move_wallet($t, $a, 'credit', $amount, ['journal' => $j, 'date' => $date, 'type' => 'commission', 'reference' => $ref, 'maker' => $maker, 'approver' => $approver]); audit('agent.commission_paid', 'success', ['branch_id' => $b, 'target_type' => 'agent', 'target_id' => $agent, 'after' => ['receipt' => $ref, 'amount' => $amount]]); return $ref;
}
/** Takes a settlement back. Cash returns through the same till. */
function reverse_settlement(int $t, array $day, string $ref, string $reason, int $maker, int $approver): string
{
    $c = one("SELECT * FROM cash_transactions WHERE tenant_id = ? AND source_type = 'agent' AND source_reference = ?", [$t, $ref]); $cash = $s = null; if ($c !== null) { $cash = lock_cash($t, (int) $c['cash_account_id']); $s = till_session($t, (int) $cash['id']); need($s !== null && $s['business_date'] === $day['business_date'], $cash['name'] . ' must be open, because the cash goes back through the same till.'); }
    $a = agent_behind($t, $ref); $r = one('SELECT * FROM agent_settlements WHERE tenant_id = ? AND reference = ?', [$t, $ref]); need($r !== null && $r['status'] === 'posted' && $r['reversal_of_id'] === null, 'This settlement has already been reversed.'); need((int) $a['user_id'] !== (int) $GLOBALS['kudixAccount']['id'], 'You cannot decide about your own wallet.'); $date = $day['business_date']; $new = tenant_number($t, 'receipt_rv', 'RV-'); $j = reverse_journal($t, (int) $r['journal_entry_id'], $date, $new, $reason);
    if ($c !== null) { move_cash($t, $cash, $s, $c['direction'] === 'in' ? 'out' : 'in', $c['amount'], ['journal' => $j, 'date' => $date, 'type' => $c['txn_type'], 'source' => 'agent', 'reference' => $new, 'maker' => $maker, 'approver' => $approver, 'reversal_of' => (int) $c['id'], 'reason' => $reason]); } undo_agent($t, $day, $a, $ref, $new, $reason, $maker, $approver);
    q("INSERT INTO agent_settlements (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, agent_id, period_from, period_to, settlement_type, commission_total) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [$t, $r['branch_id'], $new, $date, $r['currency'], $r['amount'], $r['channel'], $j, $r['id'], $reason, $maker, $approver, gmdate('Y-m-d H:i:s'), $GLOBALS['kudixAccount']['id'], "Reversal of $ref", $r['agent_id'], $r['period_from'], $r['period_to'], $r['settlement_type'], $r['commission_total']]); q("UPDATE agent_settlements SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $r['id']]);
    audit('agent.settlement_reversed', 'success', ['branch_id' => $r['branch_id'], 'target_type' => 'agent', 'target_id' => $r['agent_id'], 'reason' => $reason, 'after' => ['receipt' => $ref, 'reversal' => $new, 'journal' => $j]]); return $new;
}

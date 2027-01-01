// Savings rules: products, limits, fees, signing rules, receipts, reversals and closing.
//
//  * Interest rates are percent a year. Accrued interest keeps ten decimals and is rounded only when paid.
//  * Product limits and the minimum balance can never be passed, even with approval.
//  * A frozen account moves no money. A dormant account accepts deposits but pays nothing out until reactivated.
//  * One receipt is one journal. Its fee, and both sides of a transfer, share the receipt's reference and are
//    reversed together.

const SAVINGS_TYPES = ['deposit' => 'Deposit', 'withdrawal' => 'Withdrawal', 'transfer_in' => 'Transfer in', 'transfer_out' => 'Transfer out', 'fee' => 'Fee', 'interest' => 'Interest', 'loan_disbursement' => 'Loan paid out', 'loan_repayment' => 'Loan repayment', 'susu_payout' => 'Susu payout', 'fixed_deposit' => 'Fixed deposit', 'adjustment' => 'Adjustment'];
const FEE_EVENTS = ['withdrawal' => 'Each withdrawal', 'transfer' => 'Each transfer out', 'monthly' => 'Every month end', 'closing' => 'When the account closes', 'manual' => 'Only when staff charge it'];
const SIGNING_RULES = ['single' => 'Account holder', 'any' => 'Any one signatory', 'minimum' => 'A minimum number of signatories', 'all' => 'All signatories'];

/** Adds a check digit, so that a mistyped account number is noticed. */
function check_digit(string $digits): string
{
    $sum = 0;
    foreach (str_split(strrev($digits)) as $i => $d) { $n = (int) $d * ($i % 2 === 0 ? 2 : 1); $sum += $n > 9 ? $n - 9 : $n; }
    return $digits . (10 - $sum % 10) % 10;
}
/** Locks accounts in a fixed order and adds each one's product and customer. */
function lock_accounts(int $t, array $ids): array
{
    $ids = array_unique(array_map('intval', $ids)); sort($ids); $r = [];
    foreach ($ids as $id) { $a = one('SELECT * FROM savings_accounts WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($a !== null, 'That account was not found.'); $r[$id] = $a; }
    foreach ($r as &$a) { $a['product'] = one('SELECT * FROM savings_products WHERE tenant_id = ? AND id = ?', [$t, $a['savings_product_id']]); $a['customer'] = one('SELECT * FROM customers WHERE tenant_id = ? AND id = ?', [$t, $a['customer_id']]); }
    return $r;
}
/** What the customer may take out: the balance less held amounts and the product's minimum balance. */
function available(array $a): string { $v = bcsub(bcsub($a['ledger_balance'], $a['hold_amount'], 4), $a['product']['min_balance'] ?? $a['min_balance'], 4); return bccomp($v, '0', 4) < 0 ? '0.0000' : $v; }
/** True for a customer's guaranteed fund. $a is an account with its product, or with the column is_guarantee_fund. */
function is_gf(array $a): bool { return !empty($a['product']['is_guarantee_fund'] ?? $a['is_guarantee_fund'] ?? 0); }
/** Why the guaranteed fund of a customer cannot be paid back now: a loan that still has to be paid, or null. For a group, a loan that a member has through the group counts too. */
function gf_loan_left(int $t, int $customer): ?string
{
    foreach (q("SELECT l.loan_number, l.status, l.customer_id, c.display_name, (SELECT COALESCE(SUM(w.amount),0) FROM loan_write_offs w WHERE w.tenant_id = l.tenant_id AND w.loan_id = l.id AND w.status = 'posted') - (SELECT COALESCE(SUM(r.amount),0) FROM loan_repayments r WHERE r.tenant_id = l.tenant_id AND r.loan_id = l.id AND r.repayment_type = 'recovery' AND r.status = 'posted' AND r.reversal_of_id IS NULL) AS lost FROM loans l JOIN customers c ON c.tenant_id = l.tenant_id AND c.id = l.customer_id WHERE l.tenant_id = ? AND l.status IN ('pending_disbursement','active','in_arrears','written_off') AND (l.customer_id = ? OR l.loan_application_id IN (SELECT a.id FROM loan_applications a JOIN group_loans g ON g.tenant_id = a.tenant_id AND g.id = a.group_loan_id WHERE a.tenant_id = l.tenant_id AND g.customer_id = ?)) ORDER BY l.id", [$t, $customer, $customer]) as $l) {
        if ($l['status'] === 'written_off' && bccomp((string) $l['lost'], '0', 4) <= 0) { continue; } $who = (int) $l['customer_id'] === $customer ? 'This customer' : $l['display_name'];
        return $who . ' has loan ' . $l['loan_number'] . ($l['status'] === 'pending_disbursement' ? ', which waits to be paid out' : ', which is not fully paid') . '. The guaranteed fund is paid back only when there is no loan to pay.';
    } return null;
}
/** Current fees of a product for an event, with the amount due. Zero amounts are left out. */
function fees_due(int $t, int $product, string $event, string $date, string $amount, int $decimals): array
{
    $r = [];
    foreach (q("SELECT * FROM fee_definitions WHERE tenant_id = ? AND savings_product_id = ? AND event_code = ? AND is_active = 1 AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) ORDER BY id", [$t, $product, $event, $date, $date]) as $f) {
        $v = $f['calculation'] === 'fixed' ? $f['amount'] : bcdiv(bcmul($amount, (string) $f['rate'], 12), '100', 12);
        if ($f['min_amount'] !== null && bccomp($v, $f['min_amount'], 12) < 0) { $v = $f['min_amount']; } if ($f['max_amount'] !== null && bccomp($v, $f['max_amount'], 12) > 0) { $v = $f['max_amount']; }
        $v = money_round($v, $decimals); if (bccomp($v, '0', 4) > 0) { $r[] = ['id' => (int) $f['id'], 'name' => $f['name'], 'amount' => $v, 'gl' => $f['income_gl_account_id']]; }
    }
    return $r;
}
/** An approved request to close the account that has not been paid out yet. */
function closing_request(int $t, int $account): ?array { return one("SELECT * FROM approval_requests WHERE tenant_id = ? AND action_code = 'savings.close' AND subject_type = 'savings_account' AND subject_id = ? AND status = 'approved' LIMIT 1", [$t, $account]); }

function check_paying_in(int $t, array $a, string $amount): void
{
    $p = $a['product']; $c = $a['currency'];
    need(in_array($a['status'], ['active', 'dormant'], true), 'Account ' . $a['account_number'] . ' is ' . $a['status'] . ' and cannot receive money.'); need($a['customer']['status'] === 'active' || (is_gf($a) && $a['customer']['status'] === 'pending'), 'This customer is not active.');
    need(closing_request($t, (int) $a['id']) === null, 'Account ' . $a['account_number'] . ' is being closed.');
    need($p['min_deposit'] === null || bccomp($amount, $p['min_deposit'], 4) >= 0, 'The smallest deposit for this product is ' . money($p['min_deposit'], $c) . '.'); need($p['max_deposit'] === null || bccomp($amount, $p['max_deposit'], 4) <= 0, 'The largest deposit for this product is ' . money($p['max_deposit'], $c) . '.');
    if (bccomp($p['min_opening_balance'], $amount, 4) > 0 && one("SELECT id FROM savings_transactions WHERE tenant_id = ? AND savings_account_id = ? AND status = 'posted' AND reversal_of_id IS NULL AND direction = 'credit' LIMIT 1", [$t, $a['id']]) === null) { throw new DomainException('The first deposit must be at least ' . money($p['min_opening_balance'], $c) . '.'); }
}
function check_paying_out(int $t, array $a, string $amount, string $date): void
{
    $p = $a['product']; $c = $a['currency']; $rules = json_decode((string) $p['closure_rules'], true) ?: [];
    need($a['status'] !== 'dormant', 'Account ' . $a['account_number'] . ' is dormant. Reactivate it before paying out.'); need($a['status'] === 'active', 'Account ' . $a['account_number'] . ' is ' . $a['status'] . ' and cannot pay out.'); need($a['customer']['status'] === 'active', 'This customer is not active.');
    need(closing_request($t, (int) $a['id']) === null, 'Account ' . $a['account_number'] . ' is being closed. Pay out the closing balance instead.');
    need(empty($rules['locked_until_target']) || ($a['target_date'] !== null && $a['target_date'] <= $date), 'This account pays out only from ' . ($a['target_date'] === null ? 'its target date' : show_date($a['target_date'])) . '.');
    need($p['min_withdrawal'] === null || bccomp($amount, $p['min_withdrawal'], 4) >= 0, 'The smallest withdrawal for this product is ' . money($p['min_withdrawal'], $c) . '.'); need($p['max_withdrawal'] === null || bccomp($amount, $p['max_withdrawal'], 4) <= 0, 'The largest withdrawal for this product is ' . money($p['max_withdrawal'], $c) . '.');
    if ($p['daily_withdrawal_limit'] !== null) {
        $used = (string) q("SELECT COALESCE(SUM(amount),0) FROM savings_transactions WHERE tenant_id = ? AND savings_account_id = ? AND txn_date = ? AND status = 'posted' AND reversal_of_id IS NULL AND txn_type IN ('withdrawal','transfer_out')", [$t, $a['id'], $date])->fetchColumn();
        need(bccomp(bcadd($used, $amount, 4), $p['daily_withdrawal_limit'], 4) <= 0, 'This product allows ' . money($p['daily_withdrawal_limit'], $c) . ' a day. ' . money($used, $c) . ' has been taken today.');
    }
}
/** Checks who signed. Returns their names for the record. */
function check_signers(int $t, array $a, array $sent): string
{
    if ($a['signing_rule'] === 'single') { return ''; }
    $all = q("SELECT s.customer_id, s.is_mandatory, c.display_name FROM savings_account_signatories s JOIN customers c ON c.tenant_id = s.tenant_id AND c.id = s.customer_id WHERE s.tenant_id = ? AND s.savings_account_id = ? AND s.status = 'active' ORDER BY c.display_name", [$t, $a['id']])->fetchAll();
    $sent = array_map('intval', $sent); $names = [];
    foreach ($all as $s) { $in = in_array((int) $s['customer_id'], $sent, true); need($in || !$s['is_mandatory'], $s['display_name'] . ' must sign.'); if ($in) { $names[] = $s['display_name']; } }
    $min = ['any' => 1, 'all' => count($all), 'minimum' => (int) $a['min_signatories']][$a['signing_rule']];
    need($all !== [] && count($names) >= max(1, $min), 'This account needs ' . ($a['signing_rule'] === 'all' ? 'every signatory' : ($min === 1 ? 'one signatory' : $min . ' signatories')) . '. Tick each person who signed.');
    return 'Signed by ' . implode(', ', $names);
}

/**
 * Posts one receipt and returns its reference.
 * $legs: [account ID, type, 'credit' or 'debit', amount, fee or null]. $till: [cash account, session, 'in' or 'out', amount] or null.
 * $o: prefix, branch, notes, maker, approver, channel, interest_from, interest_to, date, lines (extra journal lines), gf (an approved payment of a loan from its guaranteed fund).
 */
function post_receipt(int $t, array $day, array &$accounts, array $legs, ?array $till, array $o): string
{
    $legs = array_values(array_filter($legs, static fn($l) => bccomp($l[3], '0', 4) > 0)); need($legs !== [], 'There is nothing to post.');
    $date = $o['date'] ?? $day['business_date']; $ref = tenant_number($t, 'receipt_' . strtolower($o['prefix']), $o['prefix'] . '-'); $lines = []; $me = $GLOBALS['kudixAccount']['id'] ?? null;
    foreach ($legs as [$id, $type, $side, $amount, $fee]) {
        $a = $accounts[$id]; need($side === 'credit' || !is_gf($a) || ($type === 'withdrawal' && (($o['approver'] ?? null) !== null || (function_exists('gf_approver') && gf_approver((int) $a['branch_id'])))) || ($type === 'loan_repayment' && !empty($o['gf'])) || ($type === 'transfer_out' && !empty($o['correction'])), 'Money leaves a guaranteed fund only after approval: to the customer in cash, or to their loan.');
        $b = (int) $a['branch_id']; $p = (int) $a['savings_product_id']; $signed = $side === 'debit' ? $amount : '-' . $amount;
        $lines[] = [$b, gl_account($t, 'savings.control', $date, $b, $p), $signed, (int) $a['customer_id'], 'savings_account', $id];
        if ($type === 'fee') { $lines[] = [$b, (int) ($fee['gl'] ?? gl_account($t, 'savings.fee_income', $date, $b, $p)), bcmul($signed, '-1', 4), (int) $a['customer_id'], 'savings_fee', $id]; }
        if ($type === 'interest') { $lines[] = [$b, gl_account($t, 'savings.interest_payable', $date, $b, $p), bcmul($signed, '-1', 4), (int) $a['customer_id'], 'savings_interest', $id]; }
    }
    foreach ($o['lines'] ?? [] as $l) { $lines[] = $l; }
    $first = $accounts[$legs[0][0]]; $main = $legs[array_key_last($legs)];
    foreach ($legs as $l) { if (in_array($l[1], ['deposit', 'withdrawal', 'transfer_out'], true)) { $main = $l; } }
    if ($till !== null) { $lines[] = [(int) $till[0]['branch_id'], (int) $till[0]['gl_account_id'], $till[2] === 'in' ? $till[3] : '-' . $till[3], (int) $first['customer_id'], 'cash_account', (int) $till[0]['id']]; }
    $journal = post_journal($t, ['branch' => $o['branch'], 'date' => $date, 'currency' => $day['currency'], 'source' => 'savings', 'reference' => $ref, 'description' => SAVINGS_TYPES[$main[1]] . ' ' . $accounts[$main[0]]['account_number'] . ' ' . $accounts[$main[0]]['account_name']], $lines);
    if ($till !== null) { move_cash($t, $till[0], $till[1], $till[2], $till[3], ['journal' => $journal, 'date' => $date, 'type' => $till[2] === 'in' ? 'deposit' : 'withdrawal', 'source' => 'savings', 'reference' => $ref, 'customer' => (int) $first['customer_id'], 'notes' => $o['notes'] ?? null, 'maker' => $o['maker'] ?? $me, 'approver' => $o['approver'] ?? null]); }
    $n = 0; $moved = [];
    foreach ($legs as [$id, $type, $side, $amount, $fee]) {
        $a = &$accounts[$id]; $a['ledger_balance'] = $side === 'credit' ? bcadd($a['ledger_balance'], $amount, 4) : bcsub($a['ledger_balance'], $amount, 4); need(bccomp($a['ledger_balance'], '0', 4) >= 0, 'There is not enough money in account ' . $a['account_number'] . '.');
        $other = null; if ($type === 'transfer_in' || $type === 'transfer_out') { foreach ($legs as $l) { if ($l[0] !== $id && in_array($l[1], ['transfer_in', 'transfer_out'], true)) { $other = $l[0]; } } }
        q("INSERT INTO savings_transactions (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, created_by, approved_by, approved_at, posted_by, notes, savings_account_id, direction, txn_type, balance_after, transfer_group, counterparty_account_id, teller_session_id, fee_definition_id, interest_from, interest_to) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [$t, $o['branch'], ++$n === 1 ? $ref : "$ref-$n", $date, $a['currency'], $amount, $o['channel'] ?? 'branch', $journal, $o['maker'] ?? $me, $o['approver'] ?? null, isset($o['approver']) ? gmdate('Y-m-d H:i:s') : null, $me, ($type === 'fee' ? ($fee['name'] ?? null) : null) ?? ($o['notes'] ?? null), $id, $side, $type, $a['ledger_balance'], $ref, $other, $till[1]['id'] ?? null, $fee['id'] ?? null, $type === 'interest' ? ($o['interest_from'] ?? null) : null, $type === 'interest' ? ($o['interest_to'] ?? null) : null]);
        $active = in_array($type, ['deposit', 'withdrawal', 'transfer_in', 'transfer_out', 'susu_payout', 'loan_disbursement', 'loan_repayment', 'fixed_deposit'], true);
        q('UPDATE savings_accounts SET ledger_balance = ?' . ($type === 'interest' ? ', accrued_interest = accrued_interest - ' . bcadd($amount, '0', 4) : '') . ($active ? ', last_transaction_on = ?' : '') . ' WHERE tenant_id = ? AND id = ?', [$a['ledger_balance'], ...($active ? [$date] : []), $t, $id]);
        if ($type === 'deposit' || $type === 'transfer_in') { $moved[$id] = true; }
        unset($a);
    }
    foreach (array_keys($moved) as $id) { refresh_schedule($t, $id); }
    foreach ($legs as [$id, $type, , $amount]) { $event = ['deposit' => 'savings.deposit', 'withdrawal' => 'savings.withdrawal', 'transfer_in' => 'savings.transfer', 'transfer_out' => 'savings.transfer', 'fee' => $main[1] === 'fee' ? 'savings.charge' : null, 'interest' => ($o['prefix'] ?? '') === 'IN' ? 'savings.interest' : null][$type] ?? null; if ($event !== null) { $a = $accounts[$id]; tell_customer($t, $event, (int) $a['customer_id'], ['amount' => money($amount, $a['currency']), 'account' => $a['account_number'], 'balance' => money($a['ledger_balance'], $a['currency']), 'receipt' => $ref], "$ref:$id"); } }
    audit('savings.' . $main[1], 'success', ['branch_id' => $o['branch'], 'target_type' => 'savings_receipt', 'target_id' => $ref, 'after' => ['account' => $accounts[$main[0]]['account_number'], 'amount' => $main[3], 'journal' => $journal]]);
    return $ref;
}
/** Deposit, withdrawal or transfer after every rule has been checked. $r: kind, from, to, amount, notes, signers. */
function post_movement(int $t, array $day, array $r, ?array $till, int $branch, ?int $maker = null, ?int $request = null): string
{
    $out = $r['from'] ?? null; $in = $r['to'] ?? null; $accounts = lock_accounts($t, array_filter([$out, $in])); $amount = $r['amount']; $notes = [trim((string) ($r['notes'] ?? ''))]; $legs = []; $date = $day['business_date'];
    need($out !== $in, 'Choose two different accounts.'); branch_limit($t, $branch, $r['kind'], $amount, $day['currency']);
    foreach ($accounts as $a) { need($day['allow_interbranch'] || (int) $a['branch_id'] === $branch, 'Your institution allows transactions only at the account\'s own branch.'); foreach (array_filter([$maker, (int) $GLOBALS['kudixAccount']['id']]) as $who) { need(!is_own_customer($t, $who, (int) $a['customer_id']), 'Staff cannot handle transactions on their own account. Ask a colleague.'); } }
    if ($out !== null) {
        $a = $accounts[$out]; need(!is_gf($a) || $r['kind'] === 'withdrawal', 'A guaranteed fund cannot be transferred.'); need(!is_gf($a) || $request !== null || (function_exists('gf_approver') && gf_approver((int) $a['branch_id'])), 'Taking money out of a guaranteed fund needs approval first.'); if (is_gf($a)) { $owes = gf_loan_left($t, (int) $a['customer_id']); need($owes === null, (string) $owes); } check_paying_out($t, $a, $amount, $date); $notes[] = check_signers($t, $a, $r['signers'] ?? []);
        $legs[] = [$out, $r['kind'] === 'transfer' ? 'transfer_out' : 'withdrawal', 'debit', $amount, null]; $total = $amount;
        foreach (fees_due($t, (int) $a['savings_product_id'], $r['kind'], $date, $amount, (int) $day['currency_decimals']) as $f) { $legs[] = [$out, 'fee', 'debit', $f['amount'], $f]; $total = bcadd($total, $f['amount'], 4); }
        need(bccomp(available($a), $total, 4) >= 0, (is_gf($a) ? 'The part of the guaranteed fund that is not held for a loan is ' : 'The available balance is ') . money(available($a), $a['currency']) . (bccomp($total, $amount, 4) > 0 ? '. This needs ' . money($total, $a['currency']) . ', including fees.' : '.'));
    }
    if ($in !== null) { check_paying_in($t, $accounts[$in], $amount); $legs[] = [$in, $r['kind'] === 'transfer' ? 'transfer_in' : 'deposit', 'credit', $amount, null]; }
    if ($request !== null) { request_done($t, $request); }
    return post_receipt($t, $day, $accounts, $legs, $r['kind'] === 'transfer' ? null : [$till['cash'], $till['session'], $r['kind'] === 'deposit' ? 'in' : 'out', $amount], ['prefix' => ['deposit' => 'DP', 'withdrawal' => 'WD', 'transfer' => 'TR'][$r['kind']], 'branch' => $branch, 'notes' => mb_substr(implode('. ', array_filter($notes)), 0, 500) ?: null, 'maker' => $maker, 'approver' => $request === null ? null : approver_of($t, $request)]);
}
/** Reverses a whole receipt: every savings line, its fee and its cash. $whole is set only when a susu or loan receipt is reversed from its own page. */
function reverse_receipt(int $t, array $day, string $ref, string $reason, int $maker, ?int $approver, bool $whole = false): string
{
    need($whole || preg_match('/^(SP|LD|LR|LF|FO|FP|FB|FR|MP|MW)-/', $ref) !== 1, 'Reverse this from its own page: susu, loan, fixed deposit or payment.'); need(!str_starts_with($ref, 'CT-'), 'This money came from a transfer. The General Manager can transfer it again.');
    $find = static fn(): array => q('SELECT * FROM savings_transactions WHERE tenant_id = ? AND transfer_group = ? ORDER BY id', [$t, $ref])->fetchAll(); $rows = $find(); need($rows !== [], 'That receipt was not found.');
    $cashRow = one("SELECT * FROM cash_transactions WHERE tenant_id = ? AND source_type = 'savings' AND source_reference = ?", [$t, $ref]); $cash = null; $session = null;
    if ($cashRow !== null) { [$cash, $session] = cash_of_entry($t, $day, $cashRow, 'gf'); }
    $accounts = lock_accounts($t, array_column($rows, 'savings_account_id'));
    foreach ($find() as $r) {
        $a = $accounts[(int) $r['savings_account_id']]; need($r['status'] === 'posted' && $r['reversal_of_id'] === null, 'This receipt has already been reversed.'); need(one("SELECT id FROM fund_transfers WHERE tenant_id = ? AND source_type = 'gf' AND source_id = ? LIMIT 1", [$t, $r['id']]) === null, 'The money of this entry was moved to another account by a transfer.'); need(in_array($r['txn_type'], ['deposit', 'withdrawal', 'transfer_in', 'transfer_out', 'fee', 'susu_payout', 'loan_disbursement', 'loan_repayment', 'fixed_deposit'], true), 'Interest cannot be reversed here.');
        need(!in_array($a['status'], ['closed', 'frozen'], true), 'Account ' . $a['account_number'] . ' is ' . $a['status'] . '.'); need(!is_own_customer($t, (int) $GLOBALS['kudixAccount']['id'], (int) $a['customer_id']), 'Staff cannot handle transactions on their own account. Ask a colleague.');
        need($r['direction'] === 'debit' || bccomp(bcsub($a['ledger_balance'], $a['hold_amount'], 4), $r['amount'], 4) >= 0, 'Account ' . $a['account_number'] . ' no longer has enough money to reverse this. ' . (bccomp($a['hold_amount'], '0', 4) > 0 && bccomp($a['ledger_balance'], $r['amount'], 4) >= 0 ? 'Part of it is held as guarantee for a loan.' : 'Reverse the later activity first.'));
    }
    $new = tenant_number($t, 'receipt_rv', 'RV-'); $journal = reverse_journal($t, (int) $rows[0]['journal_entry_id'], $day['business_date'], $new, $reason); $me = $GLOBALS['kudixAccount']['id'];
    if ($cashRow !== null) { move_cash($t, $cash, $session, $cashRow['direction'] === 'in' ? 'out' : 'in', $cashRow['amount'], ['journal' => $journal, 'date' => $day['business_date'], 'type' => $cashRow['txn_type'], 'source' => 'savings', 'reference' => $new, 'customer' => $cashRow['customer_id'], 'maker' => $maker, 'approver' => $approver, 'reversal_of' => (int) $cashRow['id'], 'reason' => $reason]); }
    foreach ($rows as $n => $r) {
        $id = (int) $r['savings_account_id']; $back = $r['direction'] === 'debit'; $accounts[$id]['ledger_balance'] = $back ? bcadd($accounts[$id]['ledger_balance'], $r['amount'], 4) : bcsub($accounts[$id]['ledger_balance'], $r['amount'], 4);
        q("INSERT INTO savings_transactions (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, savings_account_id, direction, txn_type, balance_after, transfer_group, counterparty_account_id, teller_session_id, fee_definition_id) VALUES (?,?,?,?,?,?, 'posted', 'branch', ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [$t, $r['branch_id'], $n === 0 ? $new : $new . '-' . ($n + 1), $day['business_date'], $r['currency'], $r['amount'], $journal, $r['id'], $reason, $maker, $approver, $approver === null ? null : gmdate('Y-m-d H:i:s'), $me, 'Reversal of ' . $r['reference'], $id, $back ? 'credit' : 'debit', $r['txn_type'], $accounts[$id]['ledger_balance'], $new, $r['counterparty_account_id'], $session['id'] ?? null, $r['fee_definition_id']]);
        q("UPDATE savings_transactions SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $r['id']]); q('UPDATE savings_accounts SET ledger_balance = ? WHERE tenant_id = ? AND id = ?', [$accounts[$id]['ledger_balance'], $t, $id]);
    }
    foreach (array_keys($accounts) as $id) { refresh_schedule($t, $id); }
    if (!$whole || !empty($GLOBALS['paymentReversal'])) { $who = []; foreach ($rows as $r) { $a = $accounts[(int) $r['savings_account_id']]; $who[$a['customer_id']] ??= [$a['customer_id'], money($r['amount'], $r['currency']), $a['account_number']]; } tell_cancelled($t, $ref, $new, $who); }
    audit('savings.reversed', 'success', ['branch_id' => $rows[0]['branch_id'], 'target_type' => 'savings_receipt', 'target_id' => $ref, 'reason' => $reason, 'after' => ['reversal' => $new, 'journal' => $journal]]);
    return $new;
}
function savings_event(int $t, int $account, string $type, ?string $old, ?string $new, string $reason, ?int $request = null): void { q('INSERT INTO savings_account_events (tenant_id, savings_account_id, event_type, old_status, new_status, reason, performed_by, approval_request_id) VALUES (?,?,?,?,?,?,?,?)', [$t, $account, $type, $old, $new, mb_substr($reason, 0, 500), $GLOBALS['kudixAccount']['id'] ?? null, $request]); }
/** What a customer receives on closing: balance and earned interest, less closing fees. */
function closing_figures(int $t, array $day, array $a): array
{
    $interest = money_round($a['accrued_interest'], (int) $day['currency_decimals']); if (bccomp($interest, '0', 4) < 0) { $interest = '0.0000'; }
    $left = bcadd($a['ledger_balance'], $interest, 4); $fees = [];
    foreach (fees_due($t, (int) $a['savings_product_id'], 'closing', $day['business_date'], $a['ledger_balance'], (int) $day['currency_decimals']) as $f) { if (bccomp($f['amount'], $left, 4) > 0) { $f['amount'] = $left; } if (bccomp($f['amount'], '0', 4) > 0) { $fees[] = $f; $left = bcsub($left, $f['amount'], 4); } }
    return ['interest' => $interest, 'fees' => $fees, 'payout' => $left];
}
/** Pays out and closes an account under an approved request. Returns the receipt reference, or '' when nothing was due. */
function close_account(int $t, array $day, array $request, ?array $till, int $branch): string
{
    $p = json_decode($request['payload'], true); $id = (int) $request['subject_id']; $to = $p['payout'] === 'transfer' ? (int) $p['to'] : null; $accounts = lock_accounts($t, array_filter([$id, $to])); $a = $accounts[$id]; need(!is_gf($a), 'A guaranteed fund account closes together with the customer.');
    need(in_array($a['status'], ['active', 'dormant'], true), 'This account is ' . $a['status'] . '.'); need($day['allow_interbranch'] || (int) $a['branch_id'] === $branch, 'Your institution allows transactions only at the account\'s own branch.'); need(bccomp($a['hold_amount'], '0', 4) === 0, 'Release the amounts held on this account first.'); need(!is_own_customer($t, (int) $GLOBALS['kudixAccount']['id'], (int) $a['customer_id']), 'Staff cannot handle transactions on their own account. Ask a colleague.');
    $f = closing_figures($t, $day, $a); $legs = [[$id, 'interest', 'credit', $f['interest'], null]]; foreach ($f['fees'] as $x) { $legs[] = [$id, 'fee', 'debit', $x['amount'], $x]; }
    $pays = bccomp($f['payout'], '0', 4) > 0; request_done($t, (int) $request['id']);
    if ($pays && $to !== null) { need($accounts[$to]['status'] === 'active' && $accounts[$to]['customer']['status'] === 'active', 'The receiving account is not active.'); $legs[] = [$id, 'transfer_out', 'debit', $f['payout'], null]; $legs[] = [$to, 'transfer_in', 'credit', $f['payout'], null]; }
    if ($pays && $to === null) { need($till !== null, 'This balance is paid out in cash at the counter.'); $legs[] = [$id, 'withdrawal', 'debit', $f['payout'], null]; }
    $ref = array_filter($legs, static fn($l) => bccomp($l[3], '0', 4) > 0) === [] ? '' : post_receipt($t, $day, $accounts, $legs, $pays && $to === null ? [$till['cash'], $till['session'], 'out', $f['payout']] : null, ['prefix' => 'CL', 'branch' => $branch, 'notes' => 'Account closed', 'maker' => (int) $request['requested_by'], 'approver' => approver_of($t, (int) $request['id']), 'interest_to' => $day['business_date']]);
    q("UPDATE savings_accounts SET status = 'closed', closed_on = ? WHERE tenant_id = ? AND id = ?", [$day['business_date'], $t, $id]); savings_event($t, $id, 'closed', $a['status'], 'closed', (string) $p['reason'], (int) $request['id']);
    audit('savings_account.closed', 'success', ['branch_id' => $a['branch_id'], 'target_type' => 'savings_account', 'target_id' => $id, 'reason' => $p['reason'], 'after' => ['payout' => $f['payout'], 'receipt' => $ref]]);
    tell_customer($t, 'savings.closed', (int) $a['customer_id'], ['account' => $a['account_number']], $id . ':' . $day['business_date']);
    return $ref;
}
/** Spreads what was paid in since the plan began over its dates, oldest first. Safe to repeat. */
function refresh_schedule(int $t, int $account): void
{
    $rows = q('SELECT * FROM savings_schedules WHERE tenant_id = ? AND savings_account_id = ? ORDER BY due_date', [$t, $account])->fetchAll(); if ($rows === []) { return; }
    $left = (string) q("SELECT COALESCE(SUM(amount),0) FROM savings_transactions WHERE tenant_id = ? AND savings_account_id = ? AND txn_type IN ('deposit','transfer_in') AND status = 'posted' AND reversal_of_id IS NULL AND created_at >= ?", [$t, $account, min(array_column($rows, 'created_at'))])->fetchColumn();
    $today = (string) q('SELECT business_date FROM tenant_settings WHERE tenant_id = ?', [$t])->fetchColumn();
    foreach ($rows as $r) {
        if ($r['status'] === 'waived') { continue; }
        $got = bccomp($left, $r['expected_amount'], 4) >= 0 ? $r['expected_amount'] : $left; $left = bcsub($left, $got, 4);
        $status = bccomp($got, $r['expected_amount'], 4) === 0 ? 'paid' : ($r['due_date'] < $today ? 'missed' : (bccomp($got, '0', 4) > 0 ? 'part_paid' : 'due'));
        if ($status !== $r['status'] || bccomp($got, $r['received_amount'], 4) !== 0) { q('UPDATE savings_schedules SET received_amount = ?, status = ? WHERE tenant_id = ? AND id = ?', [$got, $status, $t, $r['id']]); }
    }
}

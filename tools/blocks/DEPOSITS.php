// Fixed deposits: interest, opening, daily accrual, maturity, payout, renewal, early withdrawal and reversal.
//
//  * A deposit keeps its own copy of the product's terms. Later product changes affect new deposits only.
//  * Interest is worked out for whole days from the start date, never past the maturity date. The figure so far is kept to
//    ten decimals; the ledger holds it rounded, deposit by deposit, so a payout always equals what the ledger owes.
//  * Taking money out early earns the product's lower rate for the days held. The rest of the interest is given up. Principal is never reduced.
//  * A second person approves every opening, payout, renewal, early withdrawal and reversal.
//  * Lock order: savings accounts first, then the deposit.

const DEPOSIT_METHODS = ['simple' => 'Simple: on the amount deposited', 'compound' => 'Compound: interest is added and earns too'];
const DEPOSIT_COMPOUNDING = ['monthly' => 'Every month', 'quarterly' => 'Every three months', 'semiannual' => 'Every six months', 'annual' => 'Every year'];
const DEPOSIT_INSTRUCTIONS = ['payout' => 'Pay out principal and interest', 'renew_principal' => 'Renew the principal and pay out the interest', 'renew_all' => 'Renew principal and interest together'];
const DEPOSIT_EVENTS = ['opening' => 'Opened', 'interest_accrual' => 'Interest earned', 'maturity_payout' => 'Paid out', 'renewal' => 'Renewed', 'early_withdrawal' => 'Withdrawn early'];
const DEPOSIT_ACTIONS = ['fixed_deposit.open', 'fixed_deposit.payout', 'fixed_deposit.break', 'fixed_deposit.renew'];

function deposit_filter(string $scope): array { $me = (int) $GLOBALS['kudixAccount']['id']; return $scope === 'own' ? ['(d.opened_by = ? OR c.assigned_officer_id = ?)', [$me, $me]] : branch_filter($scope, 'd.branch_id'); }
function day_gap(string $from, string $to): int { return (int) (new DateTimeImmutable($from))->diff(new DateTimeImmutable($to))->format('%r%a'); }
function day_after(string $date, int $n = 1): string { return (new DateTimeImmutable($date))->modify("+$n days")->format('Y-m-d'); }
/** The same day $n months later, or the last day of a shorter month. */
function month_after(string $date, int $n): string { $d = new DateTimeImmutable($date); $m = $d->modify('first day of this month')->modify("+$n months"); return $m->setDate((int) $m->format('Y'), (int) $m->format('n'), min((int) $d->format('j'), (int) $m->format('t')))->format('Y-m-d'); }
/** Interest from the start date up to a date, unrounded. $x holds interest_method, compounding_frequency and day_count. */
function deposit_interest(array $x, string $principal, string $rate, string $start, string $to): string
{
    if ($to <= $start) { return '0.0000000000'; } $year = bcmul('100', (string) $x['day_count'], 0); $part = static fn(string $base, int $days): string => bcdiv(bcmul(bcmul($base, $rate, 16), (string) $days, 16), $year, 16);
    $step = $x['interest_method'] === 'compound' ? (['monthly' => 1, 'quarterly' => 3, 'semiannual' => 6, 'annual' => 12][$x['compounding_frequency']] ?? 0) : 0; $base = $principal; $at = $start;
    for ($i = 1; $step > 0 && ($next = month_after($start, $i * $step)) < $to; $i++) { $base = bcadd($base, $part($base, day_gap($at, $next)), 16); $at = $next; }
    return bcadd(bcsub(bcadd($base, $part($base, day_gap($at, $to)), 16), $principal, 16), '0', 10);
}
/** The rules of a product that a deposit keeps for its whole life. */
function deposit_terms(array $p): array { return array_intersect_key($p, array_flip(['code', 'name', 'interest_rate', 'interest_method', 'compounding_frequency', 'day_count', 'early_withdrawal_allowed', 'early_withdrawal_rate'])); }
/** Checks an amount and term against the product. */
function check_deposit_terms(int $t, array $p, int $branch, string $amount, int $days, string $cur): void
{
    need((bool) $p['is_active'], 'The product ' . $p['name'] . ' is no longer offered.'); $at = array_map('intval', q('SELECT branch_id FROM product_branches WHERE tenant_id = ? AND fixed_deposit_product_id = ?', [$t, $p['id']])->fetchAll(PDO::FETCH_COLUMN)); need($at === [] || in_array($branch, $at, true), 'This product is not offered at that branch.');
    need(bccomp($amount, '0', 4) > 0 && bccomp($amount, $p['min_amount'], 4) >= 0, 'The smallest deposit for this product is ' . money($p['min_amount'], $cur) . '.'); need($p['max_amount'] === null || bccomp($amount, $p['max_amount'], 4) <= 0, 'The largest deposit for this product is ' . money($p['max_amount'] ?? '0', $cur) . '.');
    need($days >= (int) $p['min_term_days'] && $days <= (int) $p['max_term_days'], 'The term for this product is ' . number_format((int) $p['min_term_days']) . ' to ' . number_format((int) $p['max_term_days']) . ' days.');
}
function lock_deposit(int $t, int $id): array
{
    $d = one('SELECT * FROM fixed_deposits WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($d !== null, 'That deposit was not found.');
    $d['terms'] = json_decode($d['terms_snapshot'], true); $d['customer'] = one('SELECT * FROM customers WHERE tenant_id = ? AND id = ?', [$t, $d['customer_id']]); return $d;
}
/** A request about this deposit that has not been finished. */
function deposit_request(int $t, int $id, bool $lock = false): ?array { return one("SELECT * FROM approval_requests WHERE tenant_id = ? AND subject_type = 'fixed_deposit' AND subject_id = ? AND status IN ('pending','approved') AND action_code IN ('" . implode("','", DEPOSIT_ACTIONS) . "') ORDER BY id DESC LIMIT 1" . ($lock ? ' FOR UPDATE' : ''), [$t, $id]); }
/** What the customer receives today: principal, interest earned so far, interest paid, and interest given up when the deposit is broken early. */
function deposit_figures(array $d, string $date, int $dec): array
{
    $early = $d['status'] === 'active' && $d['maturity_date'] > $date; $earned = money_round($d['accrued_interest'], $dec); $pays = $earned;
    if ($early) { $pays = money_round(deposit_interest($d['terms'], $d['principal'], (string) ($d['terms']['early_withdrawal_rate'] ?? '0'), $d['start_date'], $date), $dec); if (bccomp($pays, $earned, 4) > 0) { $pays = $earned; } }
    return ['early' => $early, 'principal' => $d['principal'], 'earned' => $earned, 'interest' => $pays, 'given_up' => bcsub($earned, $pays, 4), 'total' => bcadd($d['principal'], $pays, 4)];
}
function deposit_gl(int $t, array $d, string $key, string $date): int { return gl_account($t, 'fixed_deposit.' . $key, $date, (int) $d['branch_id'], (int) $d['fixed_deposit_product_id']); }
/** One journal line of a deposit. */
function deposit_line(int $t, array $d, string $key, string $date, string $amount): array { return [(int) $d['branch_id'], deposit_gl($t, $d, $key, $date), $amount, (int) $d['customer_id'], ['control' => 'fixed_deposit', 'interest_payable' => 'fixed_deposit_interest'][$key] ?? null, $key === 'penalty_income' ? null : (int) $d['id']]; }
/** Everyone who touches a deposit must be someone other than its owner. */
function need_other_owner(int $t, array $d, ?int $maker = null): void { foreach (array_filter([$maker, (int) $GLOBALS['kudixAccount']['id']]) as $who) { need(!is_own_customer($t, $who, (int) $d['customer_id']), 'Staff cannot handle their own deposit. Ask a colleague.'); } }
/** A savings account of the same customer that can take part. */
function deposit_savings(int $t, array $accounts, int $id, array $d, bool $out): array
{
    $a = $accounts[$id] ?? null; need($a !== null && (int) $a['customer_id'] === (int) $d['customer_id'], 'Choose a savings account of this customer.'); need(in_array($a['status'], $out ? ['active'] : ['active', 'dormant'], true), 'Savings account ' . $a['account_number'] . ' is ' . $a['status'] . '.');
    need(closing_request($t, $id) === null, 'Savings account ' . $a['account_number'] . ' is being closed.'); return $a;
}
/** Records a posted event. $x: ref, date, type, amount, principal, interest, penalty, journal, maker, approver, notes, reversal_of, reason. */
function deposit_event(int $t, array $d, array $x): void
{
    q("INSERT INTO fixed_deposit_events (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, fixed_deposit_id, event_type, principal_amount, interest_amount, penalty_amount) VALUES (?,?,?,?,?,?, 'posted', 'branch', ?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [$t, $d['branch_id'], $x['ref'], $x['date'], $d['currency'], $x['amount'], $x['journal'], $x['reversal_of'] ?? null, $x['reason'] ?? null, $x['maker'], $x['approver'] ?? null, isset($x['approver']) ? gmdate('Y-m-d H:i:s') : null, $GLOBALS['kudixAccount']['id'] ?? null, $x['notes'] ?? null, $d['id'], $x['type'], $x['principal'] ?? '0', $x['interest'] ?? '0', $x['penalty'] ?? '0']);
}
/**
 * Moves the customer's money and writes the journal. Returns [receipt, journal ID].
 * $amount is what the customer pays in ($in) or receives. $method: 'savings' with $account, or 'cash' with $till.
 */
function deposit_money(int $t, array $day, array $d, string $prefix, bool $in, string $amount, string $method, array &$accounts, int $account, ?array $till, int $branch, array $lines, int $maker, ?int $approver, string $notes, string $about): array
{
    $date = $day['business_date'];
    if (bccomp($amount, '0', 4) > 0 && $method === 'savings') {
        $ref = post_receipt($t, $day, $accounts, [[$account, 'fixed_deposit', $in ? 'debit' : 'credit', $amount, null]], null, ['prefix' => $prefix, 'branch' => $branch, 'notes' => $notes, 'maker' => $maker, 'approver' => $approver, 'lines' => $lines]);
        return [$ref, (int) q('SELECT journal_entry_id FROM savings_transactions WHERE tenant_id = ? AND reference = ?', [$t, $ref])->fetchColumn()];
    }
    $cash = bccomp($amount, '0', 4) > 0; need(!$cash || $till !== null, 'Open your till first.'); $ref = tenant_number($t, 'receipt_' . strtolower($prefix), $prefix . '-'); if ($cash) { $lines[] = [(int) $till['cash']['branch_id'], (int) $till['cash']['gl_account_id'], $in ? $amount : '-' . $amount, (int) $d['customer_id'], 'cash_account', (int) $till['cash']['id']]; }
    $j = post_journal($t, ['branch' => $branch, 'date' => $date, 'currency' => $d['currency'], 'source' => 'fixed_deposit', 'reference' => $ref, 'description' => $about . ' ' . $d['deposit_number'] . ' ' . $d['customer']['display_name'], 'maker' => $maker, 'approver' => $approver], $lines);
    if ($cash) { move_cash($t, $till['cash'], $till['session'], $in ? 'in' : 'out', $amount, ['journal' => $j, 'date' => $date, 'type' => 'fixed_deposit', 'source' => 'fixed_deposit', 'reference' => $ref, 'customer' => (int) $d['customer_id'], 'maker' => $maker, 'approver' => $approver]); }
    return [$ref, $j];
}

/** Takes the money of an approved deposit and starts it. */
function start_deposit(int $t, array $day, array $request, ?array $till, int $branch): string
{
    $x = json_decode($request['payload'], true); $accounts = $x['method'] === 'savings' ? lock_accounts($t, [(int) $x['account']]) : []; $d = lock_deposit($t, (int) $request['subject_id']); $maker = (int) $request['requested_by']; $date = $day['business_date']; need($d['status'] === 'pending', 'This deposit is already ' . $d['status'] . '.');
    need_other_owner($t, $d, $maker); need($d['customer']['status'] === 'active' && (!$day['require_kyc_approval'] || $d['customer']['kyc_status'] === 'approved'), 'The customer is not active or their KYC is no longer approved.'); need($day['allow_interbranch'] || $branch === (int) $d['branch_id'], 'Your institution allows transactions only at the deposit\'s own branch.');
    $signed = ''; if ($x['method'] === 'savings') { $a = deposit_savings($t, $accounts, (int) $x['account'], $d, true); $signed = check_signers($t, $a, $x['signers'] ?? []); need(empty((json_decode((string) $a['product']['closure_rules'], true) ?: [])['locked_until_target']) || ($a['target_date'] !== null && $a['target_date'] <= $date), 'That savings account pays out only from its target date.'); need(bccomp(available($a), $d['principal'], 4) >= 0, 'The savings account has ' . money(available($a), $d['currency']) . ' available.'); }
    request_done($t, (int) $request['id']); $approver = approver_of($t, (int) $request['id']); $end = day_after($date, (int) $d['term_days']);
    [$ref, $j] = deposit_money($t, $day, $d, 'FO', true, $d['principal'], $x['method'], $accounts, (int) ($x['account'] ?? 0), $till, $branch, [deposit_line($t, $d, 'control', $date, '-' . $d['principal'])], $maker, $approver, 'Fixed deposit ' . $d['deposit_number'] . ($signed !== '' ? '. ' . $signed : ''), 'Fixed deposit opened');
    $interest = money_round(deposit_interest($d['terms'], $d['principal'], $d['interest_rate'], $date, $end), (int) $day['currency_decimals']); q("UPDATE fixed_deposits SET status = 'active', start_date = ?, maturity_date = ?, expected_interest = ? WHERE tenant_id = ? AND id = ?", [$date, $end, $interest, $t, $d['id']]);
    deposit_event($t, $d, ['ref' => $ref, 'date' => $date, 'type' => 'opening', 'amount' => $d['principal'], 'principal' => $d['principal'], 'journal' => $j, 'maker' => $maker, 'approver' => $approver, 'notes' => $x['method'] === 'savings' ? 'From savings' : 'Cash']);
    audit('fixed_deposit.opened', 'success', ['branch_id' => $d['branch_id'], 'target_type' => 'fixed_deposit', 'target_id' => $d['id'], 'after' => ['number' => $d['deposit_number'], 'amount' => $d['principal'], 'matures' => $end, 'interest' => $interest, 'receipt' => $ref, 'journal' => $j]]);
    tell_customer($t, 'deposit.opened', (int) $d['customer_id'], ['amount' => money($d['principal'], $d['currency']), 'deposit' => $d['deposit_number'], 'maturity' => show_date($end), 'interest' => money($interest, $d['currency'])], $ref); return $ref;
}
/** Pays out a matured deposit, or breaks a running one. The approved amount must still be right. */
function pay_deposit(int $t, array $day, array $request, ?array $till, int $branch): string
{
    $x = json_decode($request['payload'], true); $accounts = $x['method'] === 'savings' ? lock_accounts($t, [(int) $x['account']]) : []; $d = lock_deposit($t, (int) $request['subject_id']); $maker = (int) $request['requested_by']; $date = $day['business_date']; $break = $request['action_code'] === 'fixed_deposit.break';
    need_other_owner($t, $d, $maker); need($d['status'] === ($break ? 'active' : 'matured'), 'This deposit is ' . str_replace('_', ' ', $d['status']) . '.'); need(!$break || !empty($d['terms']['early_withdrawal_allowed']), 'This deposit cannot be taken out before it matures.'); need($day['allow_interbranch'] || $branch === (int) $d['branch_id'], 'Your institution allows transactions only at the deposit\'s own branch.');
    $f = deposit_figures($d, $date, (int) $day['currency_decimals']); need(bccomp($f['total'], $request['amount'], 4) === 0, 'The amount has changed since this was requested. Ask again.'); if ($x['method'] === 'savings') { deposit_savings($t, $accounts, (int) $x['account'], $d, false); }
    request_done($t, (int) $request['id']); $approver = approver_of($t, (int) $request['id']); $lines = [deposit_line($t, $d, 'control', $date, $d['principal']), deposit_line($t, $d, 'interest_payable', $date, $f['earned']), deposit_line($t, $d, 'penalty_income', $date, bcmul($f['given_up'], '-1', 4))];
    [$ref, $j] = deposit_money($t, $day, $d, $break ? 'FB' : 'FP', false, $f['total'], $x['method'], $accounts, (int) ($x['account'] ?? 0), $till, $branch, $lines, $maker, $approver, 'Fixed deposit ' . $d['deposit_number'] . ($break ? ', taken out early' : ', matured'), $break ? 'Fixed deposit withdrawn early' : 'Fixed deposit paid out');
    q('UPDATE fixed_deposits SET status = ?, closed_on = ?, accrued_interest = 0 WHERE tenant_id = ? AND id = ?', [$break ? 'broken' : 'paid_out', $date, $t, $d['id']]);
    deposit_event($t, $d, ['ref' => $ref, 'date' => $date, 'type' => $break ? 'early_withdrawal' : 'maturity_payout', 'amount' => $f['total'], 'principal' => $d['principal'], 'interest' => $f['earned'], 'penalty' => $f['given_up'], 'journal' => $j, 'maker' => $maker, 'approver' => $approver, 'notes' => mb_substr(($x['method'] === 'savings' ? 'To savings' : 'Cash') . (!empty($x['reason']) ? '. ' . $x['reason'] : ''), 0, 500)]);
    audit($break ? 'fixed_deposit.broken' : 'fixed_deposit.paid_out', 'success', ['branch_id' => $d['branch_id'], 'target_type' => 'fixed_deposit', 'target_id' => $d['id'], 'reason' => $x['reason'] ?? null, 'after' => ['receipt' => $ref, 'journal' => $j] + $f]);
    tell_customer($t, 'deposit.paid', (int) $d['customer_id'], ['amount' => money($f['total'], $d['currency']), 'deposit' => $d['deposit_number'], 'receipt' => $ref], $ref); return $ref;
}
/** What a renewal would look like today under the product's present terms: [product, principal, start, interest paid out]. */
function renewal_plan(int $t, array $d, string $how, string $today, int $dec): array
{
    $p = one('SELECT * FROM fixed_deposit_products WHERE tenant_id = ? AND id = ?', [$t, $d['fixed_deposit_product_id']]); $interest = money_round($d['accrued_interest'], $dec); $principal = $how === 'renew_all' ? bcadd($d['principal'], $interest, 4) : $d['principal']; $days = (int) $d['term_days'];
    // The customer's own instruction runs on without a gap. A change of mind after maturity starts today.
    $start = $d['maturity_instruction'] !== 'payout' && day_after($d['maturity_date'], $days) > $today ? $d['maturity_date'] : $today; check_deposit_terms($t, $p, (int) $d['branch_id'], $principal, $days, $d['currency']);
    return ['product' => $p, 'principal' => $principal, 'start' => $start, 'end' => day_after($start, $days), 'paid' => $how === 'renew_all' ? '0.0000' : $interest, 'interest' => $interest, 'expected' => money_round(deposit_interest($p, $principal, $p['interest_rate'], $start, day_after($start, $days)), $dec)];
}
/** Closes a matured deposit and opens the next one from it. Returns the receipt. */
function renew_deposit(int $t, array $day, array $request, int $branch): string
{
    $x = json_decode($request['payload'], true); $accounts = !empty($x['account']) ? lock_accounts($t, [(int) $x['account']]) : []; $d = lock_deposit($t, (int) $request['subject_id']); $maker = (int) $request['requested_by']; $date = $day['business_date']; need_other_owner($t, $d, $maker); need($d['status'] === 'matured', 'This deposit is ' . str_replace('_', ' ', $d['status']) . '.');
    $r = renewal_plan($t, $d, $x['how'], $date, (int) $day['currency_decimals']); need(bccomp($r['principal'], $request['amount'], 4) === 0 && bccomp((string) $x['rate'], (string) $r['product']['interest_rate'], 6) === 0, 'The terms have changed since this was requested. Ask again.'); $pays = bccomp($r['paid'], '0', 4) > 0; if ($pays) { deposit_savings($t, $accounts, (int) $x['account'], $d, false); }
    request_done($t, (int) $request['id']); $approver = approver_of($t, (int) $request['id']); $p = $r['product'];
    q("INSERT INTO fixed_deposits (tenant_id, branch_id, deposit_number, customer_id, fixed_deposit_product_id, currency, principal, interest_rate, term_days, terms_snapshot, start_date, maturity_date, expected_interest, maturity_instruction, payout_account_id, status, renewed_from_id, opened_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'active', ?, ?)", [$t, $d['branch_id'], tenant_number($t, 'fixed_deposit', 'FD-'), $d['customer_id'], $p['id'], $d['currency'], $r['principal'], $p['interest_rate'], $d['term_days'], json_encode(deposit_terms($p), JSON_THROW_ON_ERROR), $r['start'], $r['end'], $r['expected'], $x['how'], $d['payout_account_id'] ?? ($x['account'] ?: null), $d['id'], $maker]);
    $new = lock_deposit($t, (int) $GLOBALS['db']->lastInsertId()); $lines = [deposit_line($t, $d, 'control', $date, $d['principal']), deposit_line($t, $d, 'interest_payable', $date, $r['interest']), deposit_line($t, $new, 'control', $date, '-' . $r['principal'])];
    [$ref, $j] = deposit_money($t, $day, $d, 'FR', false, $r['paid'], 'savings', $accounts, (int) ($x['account'] ?? 0), null, $branch, $lines, $maker, $approver, 'Interest of fixed deposit ' . $d['deposit_number'], 'Fixed deposit renewed'); $note = ['ref' => $ref, 'date' => $date, 'journal' => $j, 'maker' => $maker, 'approver' => $approver];
    q("UPDATE fixed_deposits SET status = 'renewed', closed_on = ?, accrued_interest = 0 WHERE tenant_id = ? AND id = ?", [$date, $t, $d['id']]); deposit_event($t, $d, $note + ['type' => 'renewal', 'amount' => bcadd($d['principal'], $r['interest'], 4), 'principal' => $d['principal'], 'interest' => $r['interest'], 'notes' => 'Continued as ' . $new['deposit_number']]); deposit_event($t, $new, ['ref' => $ref . '-2', 'type' => 'opening', 'amount' => $r['principal'], 'principal' => $r['principal'], 'notes' => 'Renewed from ' . $d['deposit_number']] + $note);
    audit('fixed_deposit.renewed', 'success', ['branch_id' => $d['branch_id'], 'target_type' => 'fixed_deposit', 'target_id' => $d['id'], 'after' => ['receipt' => $ref, 'journal' => $j, 'new_deposit' => $new['deposit_number'], 'principal' => $r['principal'], 'interest_paid' => $r['paid'], 'matures' => $r['end']]]);
    tell_customer($t, 'deposit.opened', (int) $d['customer_id'], ['amount' => money($r['principal'], $d['currency']), 'deposit' => $new['deposit_number'], 'maturity' => show_date($r['end']), 'interest' => money($r['expected'], $d['currency'])], $ref); return $ref;
}
/** Why an event cannot be reversed, or null. */
function deposit_reversal_block(int $t, array $e, array $d): ?string
{
    if ($e['status'] !== 'posted' || $e['reversal_of_id'] !== null) { return 'This has already been reversed.'; } $earned = static fn(int $id): bool => one("SELECT id FROM fixed_deposit_events WHERE tenant_id = ? AND fixed_deposit_id = ? AND event_type = 'interest_accrual' LIMIT 1", [$t, $id]) !== null;
    if ($e['event_type'] === 'opening') { return $d['renewed_from_id'] !== null ? 'Reverse the renewal on the earlier deposit instead.' : ($d['status'] !== 'active' ? 'This deposit is ' . str_replace('_', ' ', $d['status']) . '.' : ($earned((int) $d['id']) ? 'This deposit has earned interest, so its opening cannot be reversed. Take the money out early instead.' : null)); }
    if ($e['event_type'] === 'renewal') { $n = one('SELECT id, status FROM fixed_deposits WHERE tenant_id = ? AND renewed_from_id = ? ORDER BY id DESC LIMIT 1', [$t, $d['id']]); return $d['status'] !== 'renewed' || $n === null || $n['status'] !== 'active' || $earned((int) $n['id']) ? 'The new deposit has moved on, so the renewal cannot be reversed.' : null; }
    return in_array($e['event_type'], ['maturity_payout', 'early_withdrawal'], true) ? (in_array($d['status'], ['paid_out', 'broken'], true) ? null : 'This deposit is ' . str_replace('_', ' ', $d['status']) . '.') : 'Interest is corrected at the payout.';
}
function reverse_deposit(int $t, array $day, string $ref, string $reason, int $maker, int $approver): string
{
    $find = static fn(): ?array => one('SELECT * FROM fixed_deposit_events WHERE tenant_id = ? AND reference = ?', [$t, $ref]); $e = $find(); need($e !== null, 'That receipt was not found.'); $row = one("SELECT * FROM cash_transactions WHERE tenant_id = ? AND source_type = 'fixed_deposit' AND source_reference = ?", [$t, $ref]); $cash = $s = null; $date = $day['business_date'];
    if ($row !== null) { $cash = lock_cash($t, (int) $row['cash_account_id']); $s = till_session($t, (int) $cash['id']); need($s !== null && $s['business_date'] === $date, $cash['name'] . ' must be open, because the cash goes back through the same till.'); } $saved = one('SELECT savings_account_id FROM savings_transactions WHERE tenant_id = ? AND transfer_group = ?', [$t, $ref]); if ($saved !== null) { lock_accounts($t, [(int) $saved['savings_account_id']]); }
    $d = lock_deposit($t, (int) $e['fixed_deposit_id']); $e = $find(); $stop = deposit_reversal_block($t, $e, $d); need($stop === null, (string) $stop); need_other_owner($t, $d, $maker);
    if ($saved !== null) { $new = reverse_receipt($t, $day, $ref, $reason, $maker, $approver, true); $j = (int) q('SELECT journal_entry_id FROM savings_transactions WHERE tenant_id = ? AND reference = ?', [$t, $new])->fetchColumn(); }
    else { $new = tenant_number($t, 'receipt_rv', 'RV-'); $j = reverse_journal($t, (int) $e['journal_entry_id'], $date, $new, $reason, $maker, $approver); if ($row !== null) { move_cash($t, $cash, $s, $row['direction'] === 'in' ? 'out' : 'in', $row['amount'], ['journal' => $j, 'date' => $date, 'type' => 'fixed_deposit', 'source' => 'fixed_deposit', 'reference' => $new, 'customer' => (int) $d['customer_id'], 'maker' => $maker, 'approver' => $approver, 'reversal_of' => (int) $row['id'], 'reason' => $reason]); } }
    $rows = q('SELECT * FROM fixed_deposit_events WHERE tenant_id = ? AND journal_entry_id = ? ORDER BY id', [$t, $e['journal_entry_id']])->fetchAll();
    foreach ($rows as $n => $r) { deposit_event($t, ['id' => $r['fixed_deposit_id']] + $d, ['ref' => $n === 0 ? $new : $new . '-' . ($n + 1), 'date' => $date, 'type' => $r['event_type'], 'amount' => $r['amount'], 'principal' => $r['principal_amount'], 'interest' => $r['interest_amount'], 'penalty' => $r['penalty_amount'], 'journal' => $j, 'maker' => $maker, 'approver' => $approver, 'notes' => 'Reversal of ' . $r['reference'], 'reversal_of' => (int) $r['id'], 'reason' => $reason]); q("UPDATE fixed_deposit_events SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $r['id']]); }
    if ($e['event_type'] === 'opening') { q("UPDATE fixed_deposits SET status = 'cancelled', closed_on = ? WHERE tenant_id = ? AND id = ?", [$date, $t, $d['id']]); }
    else {
        if ($e['event_type'] === 'renewal') { q("UPDATE fixed_deposits SET status = 'cancelled', closed_on = ? WHERE tenant_id = ? AND renewed_from_id = ? AND status = 'active'", [$date, $t, $d['id']]); }
        $upto = min($e['txn_date'], $d['maturity_date']); q('UPDATE fixed_deposits SET status = ?, closed_on = NULL, accrued_interest = ? WHERE tenant_id = ? AND id = ?', [$e['event_type'] === 'early_withdrawal' ? 'active' : 'matured', deposit_interest($d['terms'], $d['principal'], $d['interest_rate'], $d['start_date'], $upto), $t, $d['id']]);
    }
    tell_cancelled($t, $ref, $new, [[$d['customer_id'], money($e['amount'], $d['currency']), $d['deposit_number']]]);
    audit('fixed_deposit.reversed', 'success', ['branch_id' => $d['branch_id'], 'target_type' => 'fixed_deposit', 'target_id' => $d['id'], 'reason' => $reason, 'after' => ['receipt' => $ref, 'reversal' => $new, 'journal' => $j]]); return $new;
}

/** One day's interest for every running deposit, with one journal for all of them. Safe to repeat: only the change since the last time is posted. */
function accrue_deposits(int $t, array $day, string $date): int
{
    $dec = (int) $day['currency_decimals']; $lines = []; $events = []; $n = 0; $set = [];
    foreach (q("SELECT id, branch_id, fixed_deposit_product_id, customer_id, principal, interest_rate, terms_snapshot, start_date, maturity_date, accrued_interest FROM fixed_deposits WHERE tenant_id = ? AND status = 'active' AND start_date <= ? ORDER BY id FOR UPDATE", [$t, $date])->fetchAll() as $d) {
        $now = deposit_interest(json_decode($d['terms_snapshot'], true), $d['principal'], $d['interest_rate'], $d['start_date'], min(day_after($date), $d['maturity_date'])); $n++; if (bccomp($now, $d['accrued_interest'], 10) === 0) { continue; }
        $set[] = [$now, (int) $d['id']]; $more = bcsub(money_round($now, $dec), money_round($d['accrued_interest'], $dec), 4); if (bccomp($more, '0', 4) <= 0) { continue; }
        foreach ([['interest_expense', $more], ['interest_payable', '-' . $more]] as [$k, $v]) { $gl = deposit_gl($t, $d, $k, $date); $at = $d['branch_id'] . ':' . $gl . ':' . $k; $lines[$at] = [(int) $d['branch_id'], $gl, bcadd($lines[$at][2] ?? '0', $v, 4), null, $k === 'interest_payable' ? 'fixed_deposit_interest' : null, null]; }
        $events[] = [(int) $d['branch_id'], (int) $d['id'], $more];
    }
    if ($lines !== []) {
        ksort($lines); $j = post_journal($t, ['branch' => (int) q('SELECT id FROM branches WHERE tenant_id = ? ORDER BY is_head_office DESC, id LIMIT 1', [$t])->fetchColumn(), 'date' => $date, 'currency' => $day['currency'], 'source' => 'fixed_deposit_interest', 'reference' => 'FA-' . str_replace('-', '', $date), 'description' => 'Fixed deposit interest earned on ' . $date], array_values($lines));
        foreach (array_chunk($events, 200) as $part) { $v = []; foreach ($part as [$b, $id, $a]) { array_push($v, $t, $b, 'FA-' . str_replace('-', '', $date) . '-' . $id, $date, $day['currency'], $a, $j, $id, $a, $date); } q('INSERT INTO fixed_deposit_events (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, fixed_deposit_id, event_type, interest_amount, accrual_date) VALUES ' . implode(',', array_fill(0, count($part), "(?,?,?,?,?,?, 'posted', 'system', ?,?, 'interest_accrual', ?, ?)")), $v); }
    }
    foreach ($set as $s) { q('UPDATE fixed_deposits SET accrued_interest = ? WHERE tenant_id = ? AND id = ?', [$s[0], $t, $s[1]]); }
    return $n;
}
/** Tells customers that a deposit will soon mature. Each deposit is mentioned once. */
function remind_depositors(int $t, string $from, string $next): void
{
    $days = (int) policy($t, 'remind.deposit_days', $from); if ($days < 1) { return; } $day = static fn(string $d): string => (new DateTimeImmutable($d))->modify("+$days days")->format('Y-m-d');
    foreach (q("SELECT customer_id, deposit_number, currency, principal + expected_interest AS total, maturity_date FROM fixed_deposits WHERE tenant_id = ? AND status = 'active' AND maturity_date > ? AND maturity_date <= ?", [$t, $day($from), $day($next)])->fetchAll() as $d) { tell_customer($t, 'deposit.maturing', (int) $d['customer_id'], ['amount' => money($d['total'], $d['currency']), 'deposit' => $d['deposit_number'], 'maturity' => show_date($d['maturity_date'])], $d['deposit_number']); }
}
/** Marks deposits that have reached their maturity date, and tells the staff and the customers. */
function mature_deposits(int $t, string $next): int
{
    $rows = q("SELECT d.*, c.display_name FROM fixed_deposits d JOIN customers c ON c.tenant_id = d.tenant_id AND c.id = d.customer_id WHERE d.tenant_id = ? AND d.status = 'active' AND d.maturity_date <= ? ORDER BY d.id", [$t, $next])->fetchAll(); $at = [];
    foreach ($rows as $d) {
        q("UPDATE fixed_deposits SET status = 'matured' WHERE tenant_id = ? AND id = ?", [$t, $d['id']]); $at[(int) $d['branch_id']] = ($at[(int) $d['branch_id']] ?? 0) + 1; audit('fixed_deposit.matured', 'success', ['branch_id' => $d['branch_id'], 'target_type' => 'fixed_deposit', 'target_id' => $d['id'], 'after' => ['number' => $d['deposit_number'], 'instruction' => $d['maturity_instruction']]]);
        tell_customer($t, 'deposit.matured', (int) $d['customer_id'], ['amount' => money(bcadd($d['principal'], $d['expected_interest'], 4), $d['currency']), 'deposit' => $d['deposit_number'], 'interest' => money($d['expected_interest'], $d['currency'])], $d['deposit_number']);
    }
    foreach ($at as $b => $n) { notify_holders($t, ['fixed_deposits.create'], $b, $n === 1 ? 'A fixed deposit has matured' : "$n fixed deposits have matured", 'Pay them out or renew them, as each customer asked.', 'fixed_deposits.php?status=matured'); }
    return count($rows);
}

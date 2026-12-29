// The processing and application fee. The customer, or the group, pays it into the loan repayment account before a loan is applied for. Nothing is taken from the loan.
// It is income when it is received. An application uses it up when it is sent for approval: a fee is good for one application. A draft, or an application that is
// withdrawn or returned, lets it go again. One that is refused keeps it.

/** Whether this institution asks for the fee before the application: with the three roles always, otherwise when a loan product says so. */
function fee_first(int $t): bool
{
    static $is = []; return $is[$t] ??= gf_only() || (bool) q("SELECT EXISTS (SELECT 1 FROM fee_definitions WHERE tenant_id = ? AND collection = 'before_application' AND is_active = 1)", [$t])->fetchColumn();
}
/** What was paid and is not used by an application yet. */
function fee_left(int $t, int $customer): string
{
    return bcadd((string) q("SELECT (SELECT COALESCE(SUM(amount),0) FROM loan_fee_payments WHERE tenant_id = ? AND customer_id = ? AND status = 'posted' AND reversal_of_id IS NULL) - (SELECT COALESCE(SUM(fee_used),0) FROM loan_applications WHERE tenant_id = ? AND customer_id = ? AND group_loan_id IS NULL) - (SELECT COALESCE(SUM(fee_used),0) FROM group_loans WHERE tenant_id = ? AND customer_id = ?)", [$t, $customer, $t, $customer, $t, $customer])->fetchColumn(), '0', 4);
}
/** The fee for a loan of this amount. 0 when the product names none. */
function fee_needed(int $t, array $product, string $amount, string $date, int $dec): string { return bcadd(fees_total(loan_terms($t, $product, $amount, $date, $dec), 'before_application'), '0', 4); }
/** The fees of a product in words, such as "Processing fee, 2% of the loan". */
function fee_words(int $t, int $product, string $date, string $currency): string
{
    $r = []; foreach (q("SELECT * FROM fee_definitions WHERE tenant_id = ? AND loan_product_id = ? AND collection = 'before_application' AND is_active = 1 AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) ORDER BY id", [$t, $product, $date, $date]) as $f) { $r[] = $f['name'] . ', ' . ($f['calculation'] === 'fixed' ? money($f['amount'], $currency) : (float) $f['rate'] . '% of the loan' . ($f['min_amount'] !== null ? ', at least ' . money($f['min_amount'], $currency) : '') . ($f['max_amount'] !== null ? ', at most ' . money($f['max_amount'], $currency) : '')); }
    return implode('. ', $r);
}
/** What an application uses: [fee needed, fee used]. It stops when the fee was not paid. Call inside attempt(): the customer is locked, so that one fee never serves two applications. */
function take_fee(int $t, int $customer, array $product, string $amount, array $day): array
{
    if (!fee_first($t)) { return [null, '0']; } $dec = (int) $day['currency_decimals']; $need = fee_needed($t, $product, $amount, $day['business_date'], $dec); $any = bccomp($need, '0', 4) === 0; if ($any && !gf_only()) { return ['0', '0']; }
    $c = one('SELECT loan_account_number FROM customers WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $customer]); $left = fee_left($t, $customer);
    need(bccomp($left, '0', 4) > 0 && bccomp($left, $need, 4) >= 0, 'No loan can be processed. The processing and application fee ' . ($any ? 'has not been paid' : 'is ' . money($need, $day['currency']) . ', and ' . money($left, $day['currency']) . ' is paid') . '. Take it on Deposit, into loan repayment account ' . ($c['loan_account_number'] ?? '-') . ', first.');
    return [$need, $any ? $left : $need];
}
/** Receives the fee. In cash through $till, or with $lines from a transfer. Returns the receipt number. */
function post_fee(int $t, array $day, int $customer, string $amount, ?array $till, int $branch, string $note = '', ?array $lines = null): string
{
    $c = one('SELECT * FROM customers WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $customer]); need($c !== null && in_array($c['status'], ['active', 'pending'], true), 'This customer is not active.'); $me = (int) $GLOBALS['kudixAccount']['id']; $home = (int) $c['branch_id']; $date = $day['business_date']; $cur = $day['currency'];
    need(!is_own_customer($t, $me, $customer), 'Staff cannot take money for their own account. Ask a colleague.'); need($day['allow_interbranch'] || $branch === $home, 'Your institution allows transactions only at the customer\'s own branch.'); need(bccomp($amount, '0', 4) > 0, 'Enter the fee.'); need($lines !== null || $till !== null, no_till());
    $ref = tenant_number($t, 'receipt_lf', 'LF-'); $lines ??= [[(int) $till['cash']['branch_id'], (int) $till['cash']['gl_account_id'], $amount, $customer, 'cash_account', (int) $till['cash']['id']]]; $lines[] = [$home, gl_account($t, 'loan.fee_income', $date, $home), neg($amount), $customer, 'loan_income', null];
    $j = post_journal($t, ['branch' => $branch, 'date' => $date, 'currency' => $cur, 'source' => 'loan', 'reference' => $ref, 'description' => 'Processing and application fee ' . $c['loan_account_number'] . ' ' . $c['display_name']], $lines);
    if ($till !== null) { move_cash($t, $till['cash'], $till['session'], 'in', $amount, ['journal' => $j, 'date' => $date, 'type' => 'loan_fee', 'source' => 'loan', 'reference' => $ref, 'customer' => $customer]); }
    q("INSERT INTO loan_fee_payments (tenant_id, branch_id, reference, txn_date, currency, amount, status, journal_entry_id, created_by, posted_by, notes, customer_id, method, teller_session_id) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?)", [$t, $home, $ref, $date, $cur, $amount, $j, $me, $me, $note ?: null, $customer, $till === null ? 'transfer' : 'cash', $till['session']['id'] ?? null]); $id = (int) $GLOBALS['db']->lastInsertId();
    audit('loan.fee_received', 'success', ['branch_id' => $home, 'target_type' => 'loan_fee_payment', 'target_id' => $id, 'after' => ['receipt' => $ref, 'customer' => $c['customer_number'], 'amount' => $amount, 'journal' => $j]]); return $ref;
}
/** Takes a fee back, as long as no application has used it. $clearing: the ledger account that receives the money when it moves to the right account instead of going out of the till. */
function reverse_fee(int $t, array $day, string $ref, string $reason, int $maker, ?int $approver = null, ?int $clearing = null): string
{
    $r = one('SELECT * FROM loan_fee_payments WHERE tenant_id = ? AND reference = ?', [$t, $ref]); need($r !== null, 'That fee was not found.'); need($clearing !== null || $r['method'] === 'cash', 'This fee came from a transfer. The General Manager can transfer it again.');
    q('SELECT id FROM customers WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $r['customer_id']]); $r = one('SELECT * FROM loan_fee_payments WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $r['id']]); need($r['status'] === 'posted' && $r['reversal_of_id'] === null, 'This fee has already been reversed.'); need(!is_own_customer($t, (int) $GLOBALS['kudixAccount']['id'], (int) $r['customer_id']), 'Staff cannot handle their own entries. Ask a colleague.');
    need(bccomp(fee_left($t, (int) $r['customer_id']), $r['amount'], 4) >= 0, 'A loan application has already used this fee. Withdraw that application first.'); [$new, $j] = $clearing === null ? undo_receipt($t, $day, $r, $reason, $maker, $approver) : clear_receipt($t, $day, $r, $reason, $clearing);
    reverse_loan_row($t, 'loan_fee_payments', ($clearing === null ? [] : ['method' => 'transfer', 'teller_session_id' => null]) + $r, $new, $day['business_date'], $j, $reason, $maker, $approver);
    audit('loan.fee_reversed', 'success', ['branch_id' => $r['branch_id'], 'target_type' => 'loan_fee_payment', 'target_id' => $r['id'], 'reason' => $reason, 'after' => ['receipt' => $ref, 'reversal' => $new, 'amount' => $r['amount'], 'journal' => $j]]); return $new;
}

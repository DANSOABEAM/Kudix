// Payments through providers: start, send, check, post, take back.
//
//  * A payment is saved before the provider is asked, with its own reference, so it can never be lost or sent twice.
//  * Money enters the books only after KUDIX has fetched the result itself and the reference, amount and currency all match, or after a second person has seen a bank transfer in the bank.
//  * The status and the entry are saved together. A paid payment that cannot be posted, for example because the account was closed, stays visible until someone deals with it.
//  * Money sent out always needs a second person. For a savings withdrawal the amount is held on the account until the result is known.
//  * Take a lock in this order: payment, account or loan.

const PAYMENT_PURPOSES = ['savings_deposit' => 'Savings deposit', 'loan_repayment' => 'Loan repayment', 'savings_withdrawal' => 'Savings withdrawal', 'loan_disbursement' => 'Loan payout'];
const PAYMENT_STATES = ['initiated' => 'Not sent yet', 'pending' => 'Waiting for the provider', 'successful' => 'Paid', 'failed' => 'Failed', 'expired' => 'Expired', 'reversed' => 'Sent back', 'disputed' => 'Needs checking'];

/** Runs work in one transaction and returns the reason when it was refused. Nothing is saved then. */
function pay_tx(callable $work): ?string
{
    global $db; for ($try = 1; ; $try++) {
        $db->exec('SET TRANSACTION ISOLATION LEVEL READ COMMITTED'); $db->beginTransaction();
        try { $work(); $db->commit(); return null; } catch (DomainException $x) { $db->rollBack(); return $x->getMessage(); }
        catch (Throwable $x) { if ($db->inTransaction()) { $db->rollBack(); } if ($x instanceof PDOException && ($x->errorInfo[1] ?? 0) === 1213 && $try < 4) { usleep(random_int(20000, 90000)); continue; } throw $x; }
    }
}
/** Posts on behalf of the person who started the payment. The audit log shows that KUDIX did it by itself. */
function act_as(int $t, int $user, callable $work): mixed
{
    $was = [$GLOBALS['kudixAccount'] ?? null, $GLOBALS['kudixSystem'] ?? null]; $GLOBALS['kudixAccount'] = one('SELECT id, tenant_id, full_name FROM users WHERE tenant_id = ? AND id = ?', [$t, $user]); $GLOBALS['kudixSystem'] = [$t, 'Confirmed payment'];
    try { return $work(); } finally { [$GLOBALS['kudixAccount'], $GLOBALS['kudixSystem']] = $was; }
}
function payment_filter(string $scope): array { return $scope === 'own' ? ['p.initiated_by = ?', [(int) $GLOBALS['kudixAccount']['id']]] : branch_filter($scope, 'p.branch_id'); }
function lock_payment(int $t, int $id): array { $p = one('SELECT * FROM payment_transactions WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($p !== null, 'That payment was not found.'); return $p; }
/** A payment for this loan or account that is not finished yet. */
function open_payment(int $t, string $column, int $id, string $purpose): ?array { return one("SELECT * FROM payment_transactions WHERE tenant_id = ? AND $column = ? AND purpose = ? AND (status IN ('initiated','pending','disputed') OR (status = 'successful' AND posted_at IS NULL)) LIMIT 1", [$t, $id, $purpose]); }
function payment_step(int $t, array $p, string $status, string $source, mixed $said = null): void
{
    q('INSERT INTO payment_status_history (tenant_id, payment_transaction_id, old_status, new_status, source, provider_response) VALUES (?,?,?,?,?,?)', [$t, $p['id'], $p['status'] ?? null, $status, $source, $said === null ? null : json_encode(safe_answer($said), JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR)]);
}
function release_hold(int $t, array $p, string $as): void
{
    $h = one("SELECT * FROM savings_holds WHERE tenant_id = ? AND source_type = 'payment' AND source_reference = ? AND status = 'active' FOR UPDATE", [$t, $p['reference']]); if ($h === null) { return; }
    q('UPDATE savings_holds SET status = ?, released_by = ?, released_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND id = ?', [$as, $GLOBALS['kudixAccount']['id'] ?? null, $t, $h['id']]); q('UPDATE savings_accounts SET hold_amount = hold_amount - ? WHERE tenant_id = ? AND id = ?', [$h['amount'], $t, $h['savings_account_id']]);
}
/** What the borrower receives: the loan less the fees taken from it. */
function loan_net(array $l): string { return bcsub($l['principal_amount'], fees_total($l['terms'], 'deduct_at_disbursement'), 4); }

/** Saves a new payment. $r: integration, purpose, account, loan, amount, phone, network, bank_ref, signers. Call inside a transaction. Returns its ID. */
function create_payment(int $t, array $day, array $r): int
{
    $me = (int) $GLOBALS['kudixAccount']['id']; $out = in_array($r['purpose'], ['savings_withdrawal', 'loan_disbursement'], true); $i = integration($t, (int) $r['integration']); need(isset(PAYMENT_PURPOSES[$r['purpose']]), 'Choose what the payment is for.'); need($i !== null && isset(payment_routes($t, $out ? 'pay' : 'collect')[(int) $i['id']]), 'That payment route is not switched on.');
    $manual = $i['code'] === 'bank_manual'; $cur = $day['currency']; $amount = $r['amount']; $account = $loan = $hold = null; $signed = ''; $names = $i['label'];
    if (!$manual) { need(preg_match('/^\+233\d{9}$/', (string) $r['phone']) === 1, 'Enter a Ghana mobile number.'); need($i['code'] !== 'paystack' || isset(NETWORKS[$r['network']]), 'Choose the mobile network.'); need($i['code'] !== 'paystack' || bccomp($amount ?? '0', '1', 4) >= 0 || $r['purpose'] === 'loan_disbursement', 'The smallest payment here is ' . money('1', $cur) . '.'); }
    else { need($out || preg_match('/^[\w .\/-]{3,60}$/u', (string) $r['bank_ref']) === 1, 'Enter the bank\'s reference, as it appears on the statement.'); }
    if ($r['purpose'] !== 'loan_disbursement') { need($amount !== null && bccomp($amount, '0', 4) > 0, 'Enter an amount greater than zero.'); }
    if (str_starts_with($r['purpose'], 'savings')) {
        $a = lock_accounts($t, [(int) $r['account']])[(int) $r['account']]; $account = (int) $a['id']; $branch = (int) $a['branch_id']; $customer = (int) $a['customer_id']; $about = $a['account_number'] . ' ' . $a['account_name'];
        if ($out) {
            check_paying_out($t, $a, $amount, $day['business_date']); $signed = check_signers($t, $a, $r['signers'] ?? []); $hold = $amount; foreach (fees_due($t, (int) $a['savings_product_id'], 'withdrawal', $day['business_date'], $amount, (int) $day['currency_decimals']) as $f) { $hold = bcadd($hold, $f['amount'], 4); }
            need(bccomp(available($a), $hold, 4) >= 0, 'The available balance is ' . money(available($a), $cur) . (bccomp($hold, $amount, 4) > 0 ? '. This needs ' . money($hold, $cur) . ', including fees.' : '.'));
        } else { check_paying_in($t, $a, $amount); }
    } else {
        $l = lock_loan($t, (int) $r['loan']); $loan = (int) $l['id']; $branch = (int) $l['branch_id']; $customer = (int) $l['customer_id']; $about = 'loan ' . loan_label($l);
        if ($out) {
            need($l['status'] === 'pending_disbursement', 'This loan has already been paid out or cancelled.'); need(open_payment($t, 'loan_id', $loan, 'loan_disbursement') === null, 'A payout for this loan is already on its way.'); $gaps = disbursement_gaps($t, $l); need($gaps === [], implode(' ', $gaps)); $amount = loan_net($l); need(bccomp($amount, '0', 4) > 0, 'The fees are as large as the loan.');
            $app = one('SELECT created_by FROM loan_applications WHERE tenant_id = ? AND id = ?', [$t, $l['loan_application_id']]); $last = q("SELECT decided_by FROM loan_approvals WHERE tenant_id = ? AND loan_application_id = ? AND decision = 'approved' ORDER BY id DESC LIMIT 1", [$t, $l['loan_application_id']])->fetchColumn(); second_person($day, in_array($me, [(int) $app['created_by'], (int) $last], true) ? $me : 0, $l['principal_amount'], 'Someone other than the person who applied or approved must pay out the loan.');
        } else { need($l['status'] === 'written_off' || in_array($l['status'], LOAN_LIVE, true), 'This loan is ' . str_replace('_', ' ', $l['status']) . '.'); $most = $l['status'] === 'written_off' ? written_off_left($t, $loan) : loan_position($l, $day['business_date'])['total']; need(bccomp($amount, $most, 4) <= 0, 'The customer owes ' . money($most, $cur) . '. Enter that or less.'); }
    }
    need(!is_own_customer($t, $me, $customer), 'Staff cannot handle payments of their own. Ask a colleague.'); $ref = 'kp' . $t . '-' . tenant_number($t, 'payment', '') . '-' . bin2hex(random_bytes(4));
    try { q("INSERT INTO payment_transactions (tenant_id, branch_id, integration_id, reference, provider_reference, direction, purpose, customer_id, savings_account_id, loan_id, payer_account, currency, amount, initiated_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [$t, $branch, $i['id'], $ref, $manual ? ($out ? null : mb_strtoupper($r['bank_ref'])) : ($i['code'] === 'mtn_momo' ? uuid4() : null), $out ? 'payout' : 'collection', $r['purpose'], $customer, $account, $loan, $manual ? null : $r['phone'], $cur, $amount, $me]); }
    catch (PDOException $x) { if (is_duplicate($x)) { throw new DomainException('That bank reference was already used for another payment.'); } throw $x; }
    $id = (int) $GLOBALS['db']->lastInsertId(); payment_step($t, ['id' => $id], 'initiated', 'system', array_filter(['network' => $r['network'] ?? '', 'signed' => $signed]));
    if ($hold !== null) { q("INSERT INTO savings_holds (tenant_id, savings_account_id, amount, reason, source_type, source_reference, placed_by) VALUES (?,?,?, 'Payment on its way', 'payment', ?, ?)", [$t, $account, $hold, $ref, $me]); q('UPDATE savings_accounts SET hold_amount = hold_amount + ? WHERE tenant_id = ? AND id = ?', [$hold, $t, $account]); }
    audit('payment.started', 'success', ['branch_id' => $branch, 'target_type' => 'payment', 'target_id' => $id, 'after' => ['reference' => $ref, 'purpose' => $r['purpose'], 'amount' => $amount, 'route' => $names]]);
    if ($out) { request_approval($t, $branch, 'payment.payout', 'payment', $id, $amount, PAYMENT_PURPOSES[$r['purpose']] . ' of ' . money($amount, $cur) . ' by ' . $names . ', ' . $about, ['payment' => $id] + ($signed !== '' ? ['notes' => $signed] : [])); }
    elseif ($manual) { $p = lock_payment($t, $id); q("UPDATE payment_transactions SET status = 'pending' WHERE tenant_id = ? AND id = ?", [$t, $id]); payment_step($t, $p, 'pending', 'manual'); notify_holders($t, ['payments.reconcile'], $branch, 'Check a bank transfer', money($amount, $cur) . ' for ' . $about . ', bank reference ' . $r['bank_ref'], "payment.php?id=$id", $me); }
    return $id;
}
/** The words a provider call needs. */
function payment_words(int $t, array $p, array $i): array
{
    $c = one('SELECT display_name, email FROM customers WHERE tenant_id = ? AND id = ?', [$t, $p['customer_id']]); $n = q('SELECT provider_response FROM payment_status_history WHERE tenant_id = ? AND payment_transaction_id = ? ORDER BY id LIMIT 1', [$t, $p['id']])->fetchColumn(); $url = rtrim((string) $GLOBALS['config']['app_url'], '/');
    return ['reference' => $p['reference'], 'provider_reference' => $p['provider_reference'], 'amount' => $p['amount'], 'currency' => $p['currency'], 'phone' => $p['payer_account'], 'network' => (json_decode((string) $n, true) ?: [])['network'] ?? '', 'name' => $c['display_name'] ?? '', 'email' => (string) ($c['email'] ?? ''), 'direction' => $p['direction'], 'note' => PAYMENT_PURPOSES[$p['purpose']] . ' ' . $p['reference'], 'callback' => str_starts_with($url, 'https://') && isset($i['secret']['notice_key']) ? "$url/webhooks/payment.php/" . $i['secret']['notice_key'] : ''];
}
/** Sends a saved payment to its provider once. Never call this inside a transaction. Returns what to tell the user. */
function send_payment(int $t, int $id): array
{
    global $db; $p = null;
    $no = pay_tx(function () use ($t, $id, &$p): void {
        $p = lock_payment($t, $id); need($p['status'] === 'initiated', 'This payment was already sent.');
        if ($p['direction'] === 'payout') { $r = one("SELECT id FROM approval_requests WHERE tenant_id = ? AND action_code = 'payment.payout' AND subject_type = 'payment' AND subject_id = ? AND status = 'approved' FOR UPDATE", [$t, $id]); need($r !== null, 'A second person must approve this payment first.'); request_done($t, (int) $r['id']); }
        q("UPDATE payment_transactions SET status = 'pending', next_check_at = DATE_ADD(UTC_TIMESTAMP(), INTERVAL 1 MINUTE) WHERE tenant_id = ? AND id = ?", [$t, $id]); payment_step($t, $p, 'pending', 'system'); audit('payment.sent', 'success', ['branch_id' => $p['branch_id'], 'target_type' => 'payment', 'target_id' => $id]); $p['status'] = 'pending';
    }); if ($no !== null) { return answer('refused', $no); }
    $i = integration($t, (int) $p['integration_id'], true); if ($i['code'] === 'bank_manual') { q('UPDATE payment_transactions SET next_check_at = NULL WHERE tenant_id = ? AND id = ?', [$t, $id]); return answer('pending', 'Now make the transfer in your bank. Then someone else confirms it here.'); }
    $a = ask_provider($i, $p['direction'] === 'payout' ? 'pay' : 'collect', payment_words($t, $p, $i));
    pay_tx(function () use ($t, $id, $a): void {
        $p = lock_payment($t, $id); if ($p['status'] !== 'pending') { return; }
        if ($a['state'] === 'failed') { fail_payment($t, $p, 'failed', $a['message'], 'system', $a['raw']); return; }
        q('UPDATE payment_transactions SET provider_reference = COALESCE(provider_reference, ?), failure_reason = ? WHERE tenant_id = ? AND id = ?', [$a['provider_reference'] ?: null, $a['state'] === 'unknown' ? 'No clear answer yet: ' . $a['message'] : null, $t, $id]); payment_step($t, $p, 'pending', 'system', ['answer' => $a['state'], 'message' => $a['message'], 'next' => $a['next']]);
    }); return $a;
}
/** Ends a payment that did not go through and frees the held amount. */
function fail_payment(int $t, array $p, string $status, string $why, string $source, mixed $said = null): void
{
    q('UPDATE payment_transactions SET status = ?, failure_reason = ?, next_check_at = NULL WHERE tenant_id = ? AND id = ?', [$status, mb_substr($why, 0, 255) ?: null, $t, $p['id']]); payment_step($t, $p, $status, $source, $said); release_hold($t, $p, 'released'); audit('payment.' . $status, 'success', ['tenant_id' => $t, 'branch_id' => $p['branch_id'], 'target_type' => 'payment', 'target_id' => $p['id'], 'reason' => mb_substr($why, 0, 255) ?: null]);
    if ($p['initiated_by'] !== null) { notify_user($t, (int) $p['initiated_by'], 'Payment ' . ($status === 'expired' ? 'expired' : 'failed'), money($p['amount'], $p['currency']) . ', ' . PAYMENT_PURPOSES[$p['purpose']] . ($why !== '' ? '. ' . $why : ''), 'payment.php?id=' . $p['id']); }
    // An expired payment may still be settled at the provider, so the customer hears only of one that surely failed.
    if ($status === 'failed' && $p['customer_id'] !== null) { tell_customer($t, 'payment.failed', (int) $p['customer_id'], ['amount' => money($p['amount'], $p['currency']), 'reference' => $p['reference']], $p['reference']); }
}
/** Asks the provider for the result and acts on it. Never call this inside a transaction. Returns the status afterwards. */
function check_payment(int $t, int $id, string $source = 'status_check'): string
{
    $p = one('SELECT * FROM payment_transactions WHERE tenant_id = ? AND id = ?', [$t, $id]); if ($p === null) { return ''; } if ($p['status'] === 'successful' && $p['posted_at'] === null) { finish_payment($t, $id); return 'successful'; } if (!in_array($p['status'], ['pending', 'failed', 'expired', 'disputed'], true)) { return $p['status']; }
    $i = integration($t, (int) $p['integration_id'], true); if ($i['code'] === 'bank_manual') { return $p['status']; } $a = ask_provider($i, 'status', payment_words($t, $p, $i)); $paid = false;
    pay_tx(function () use ($t, $id, $a, $source, &$paid): void {
        $p = lock_payment($t, $id); if (!in_array($p['status'], ['pending', 'failed', 'expired', 'disputed'], true)) { return; } $age = time() - strtotime($p['created_at'] . ' UTC'); $out = $p['direction'] === 'payout'; $n = (int) $p['check_count'] + 1; q('UPDATE payment_transactions SET check_count = ? WHERE tenant_id = ? AND id = ?', [$n, $t, $id]);
        if ($a['state'] === 'successful') {
            $wrong = $a['reference'] !== $p['reference'] ? 'a different reference' : ($a['amount'] === null || bccomp($a['amount'], $p['amount'], 4) !== 0 ? 'a different amount' . ($a['amount'] === null ? '' : ', ' . money($a['amount'])) : (strtoupper((string) $a['currency']) !== $p['currency'] ? 'a different currency' : ''));
            if ($wrong === '' && $a['provider_reference'] !== null && one('SELECT id FROM payment_transactions WHERE tenant_id = ? AND integration_id = ? AND provider_reference = ? AND id <> ?', [$t, $p['integration_id'], $a['provider_reference'], $id]) !== null) { $wrong = 'a provider reference that belongs to another payment'; }
            if ($wrong !== '') { if ($p['status'] !== 'disputed') { q("UPDATE payment_transactions SET status = 'disputed', failure_reason = ?, next_check_at = NULL WHERE tenant_id = ? AND id = ?", ["The provider says paid, but with $wrong. Nothing was posted.", $t, $id]); payment_step($t, $p, 'disputed', $source, $a['raw']); audit('payment.disputed', 'success', ['tenant_id' => $t, 'branch_id' => $p['branch_id'], 'target_type' => 'payment', 'target_id' => $id, 'reason' => $wrong]); notify_holders($t, ['payments.reconcile'], (int) $p['branch_id'], 'A payment does not match', $p['reference'] . ': the provider gave ' . $wrong . '.', "payment.php?id=$id"); } return; }
            q("UPDATE payment_transactions SET status = 'successful', verified_at = UTC_TIMESTAMP(), provider_reference = COALESCE(?, provider_reference), provider_fee = ?, failure_reason = NULL, next_check_at = NULL WHERE tenant_id = ? AND id = ?", [$a['provider_reference'] ?: null, $a['fee'] ?? '0', $t, $id]); payment_step($t, $p, 'successful', $source, $a['raw']); audit('payment.confirmed', 'success', ['tenant_id' => $t, 'branch_id' => $p['branch_id'], 'target_type' => 'payment', 'target_id' => $id, 'after' => ['amount' => $p['amount'], 'fee' => $a['fee'], 'by' => $source]]); $paid = true; return;
        }
        if ($p['status'] !== 'pending') { return; }
        if ($a['state'] === 'failed' && ($a['raw'] !== null || $a['reference'] === $p['reference'])) { fail_payment($t, $p, 'failed', $a['message'], $source, $a['raw']); return; }
        if ($a['state'] === 'missing' && $n >= 3 && $age > ($out ? 3600 : 900)) { fail_payment($t, $p, 'failed', $a['message'], $source); return; } if (!$out && $age > 172800 && $a['state'] !== 'unknown') { fail_payment($t, $p, 'expired', 'The customer did not approve it within two days.', $source, $a['raw']); return; }
        $wait = [1, 1, 2, 5, 10, 20, 30][min($n, 7) - 1]; if ($age > 21600) { $wait = 120; } q('UPDATE payment_transactions SET next_check_at = DATE_ADD(UTC_TIMESTAMP(), INTERVAL ? MINUTE), failure_reason = ? WHERE tenant_id = ? AND id = ?', [$wait, $a['state'] === 'unknown' ? 'No clear answer yet: ' . $a['message'] : null, $t, $id]);
        if ($out && $age > 86400 && $n % 12 === 0) { notify_holders($t, ['payments.reconcile'], (int) $p['branch_id'], 'A payment out has no result', $p['reference'] . ' has waited more than a day. Ask the provider.', "payment.php?id=$id"); }
    });
    if ($paid) { finish_payment($t, $id); } return (string) q('SELECT status FROM payment_transactions WHERE tenant_id = ? AND id = ?', [$t, $id])->fetchColumn();
}
/** Posts a paid payment in the books. When it cannot be posted, the reason is kept and someone is told. */
function finish_payment(int $t, int $id): ?string
{
    $no = pay_tx(function () use ($t, $id): void { $p = lock_payment($t, $id); if ($p['posted_at'] !== null || $p['status'] !== 'successful') { return; } act_as($t, (int) $p['initiated_by'], static fn() => post_payment($t, $p)); }); if ($no === null) { return null; }
    pay_tx(function () use ($t, $id, $no): void { $p = lock_payment($t, $id); if ($p['posted_at'] !== null) { return; } if ($p['failure_reason'] === null) { notify_holders($t, ['payments.reconcile'], (int) $p['branch_id'], 'A paid payment is not in the books', $p['reference'] . ', ' . money($p['amount'], $p['currency']) . '. ' . $no, "payment.php?id=$id"); } q('UPDATE payment_transactions SET failure_reason = ? WHERE tenant_id = ? AND id = ?', [mb_substr($no, 0, 255), $t, $id]); }); return $no;
}
/** The ledger account that holds the money at a provider. */
function settlement_account(int $t, array $i, string $date, ?int $branch): int { return $i['settlement_gl_account_id'] !== null ? (int) $i['settlement_gl_account_id'] : gl_account($t, 'provider.settlement', $date, $branch); }
function post_payment(int $t, array $p): string
{
    $day = business_day($t); $i = integration($t, (int) $p['integration_id']); $date = $day['business_date']; $b = (int) $p['branch_id']; $c = (int) $p['customer_id']; $n = $p['amount']; $fee = $p['provider_fee']; $out = $p['direction'] === 'payout'; $manual = $i['code'] === 'bank_manual'; $move = $out ? '-' . bcadd($n, $fee, 4) : bcsub($n, $fee, 4);
    $lines = [[$b, settlement_account($t, $i, $date, $b), $move, $c, $manual ? null : 'provider', $manual ? null : (int) $i['id']]]; if (bccomp($fee, '0', 4) > 0) { $lines[] = [$b, gl_account($t, 'provider.charges', $date, $b), $fee, null, null, null]; } $note = mb_substr($i['label'] . ' ' . ($p['provider_reference'] ?? '') . ', ' . $p['reference'], 0, 400); $store = $manual ? 'bank' : 'mobile_money';
    $ok = $out ? one("SELECT id FROM approval_requests WHERE tenant_id = ? AND action_code = 'payment.payout' AND subject_type = 'payment' AND subject_id = ? AND status = 'executed' ORDER BY id DESC LIMIT 1", [$t, $p['id']]) : null; $by = $ok === null ? null : approver_of($t, (int) $ok['id']);
    if ($p['purpose'] === 'savings_deposit' || $p['purpose'] === 'savings_withdrawal') {
        if ($out) { release_hold($t, $p, 'consumed'); } $id = (int) $p['savings_account_id']; $accounts = lock_accounts($t, [$id]); $a = $accounts[$id]; $legs = [[$id, $out ? 'withdrawal' : 'deposit', $out ? 'debit' : 'credit', $n, null]];
        if ($out) { need(in_array($a['status'], ['active', 'dormant'], true), 'Account ' . $a['account_number'] . ' is ' . $a['status'] . '.'); foreach (fees_due($t, (int) $a['savings_product_id'], 'withdrawal', $date, $n, (int) $day['currency_decimals']) as $f) { $legs[] = [$id, 'fee', 'debit', $f['amount'], $f]; } } else { check_paying_in($t, $a, $n); }
        $ref = post_receipt($t, $day, $accounts, $legs, null, ['prefix' => $out ? 'MW' : 'MP', 'branch' => $b, 'notes' => $note, 'channel' => $store, 'approver' => $by, 'lines' => $lines]);
    } elseif ($p['purpose'] === 'loan_repayment') { $ref = post_repayment($t, $day, ['loan' => (int) $p['loan_id'], 'amount' => $n, 'method' => 'provider', 'store' => $store, 'lines' => $lines, 'note' => $note], null, $b, (int) $p['initiated_by'], null); }
    elseif ($p['purpose'] === 'loan_disbursement') { $ref = disburse_loan($t, $day, (int) $p['loan_id'], ['method' => 'provider', 'store' => $store, 'savings' => 0, 'note' => $note, 'first' => '', 'lines' => $lines, 'net' => $n], null, $b); }
    else { throw new DomainException('This kind of payment cannot be posted.'); }
    $j = (int) q("SELECT id FROM journal_entries WHERE tenant_id = ? AND source_reference = ? AND source_type IN ('savings','loan') ORDER BY id DESC LIMIT 1", [$t, $ref])->fetchColumn(); q('UPDATE payment_transactions SET journal_entry_id = ?, posted_at = UTC_TIMESTAMP(), failure_reason = NULL WHERE tenant_id = ? AND id = ?', [$j, $t, $p['id']]); audit('payment.posted', 'success', ['branch_id' => $b, 'target_type' => 'payment', 'target_id' => $p['id'], 'after' => ['receipt' => $ref, 'journal' => $j]]);
    if ($p['initiated_by'] !== null) { notify_user($t, (int) $p['initiated_by'], 'Payment received by KUDIX', PAYMENT_PURPOSES[$p['purpose']] . ' of ' . money($n, $p['currency']) . ', receipt ' . $ref, 'payment.php?id=' . $p['id']); } return $ref;
}
/** A second person saw the bank transfer in the bank. Call inside a transaction, then finish_payment(). */
function confirm_transfer(int $t, int $id, string $bankRef): void
{
    $p = lock_payment($t, $id); $i = integration($t, (int) $p['integration_id']); $me = (int) $GLOBALS['kudixAccount']['id']; need($i['code'] === 'bank_manual' && $p['status'] === 'pending', 'This payment is not waiting for you.'); need((int) $p['initiated_by'] !== $me, 'Someone other than the person who recorded it must confirm it.'); need(!is_own_customer($t, $me, (int) $p['customer_id']), 'Staff cannot handle payments of their own. Ask a colleague.'); $ref = $p['provider_reference'] ?? mb_strtoupper($bankRef); need(preg_match('/^[\w .\/-]{3,60}$/u', $ref) === 1, 'Enter the bank\'s reference, as it appears on the statement.');
    try { q("UPDATE payment_transactions SET status = 'successful', verified_at = UTC_TIMESTAMP(), provider_reference = ? WHERE tenant_id = ? AND id = ?", [$ref, $t, $id]); } catch (PDOException $x) { if (is_duplicate($x)) { throw new DomainException('That bank reference was already used for another payment.'); } throw $x; }
    payment_step($t, $p, 'successful', 'manual', ['confirmed_by' => $GLOBALS['kudixAccount']['full_name']]); audit('payment.confirmed', 'success', ['branch_id' => $p['branch_id'], 'target_type' => 'payment', 'target_id' => $id, 'after' => ['bank_reference' => $ref]]);
}
/** The receipt that a payment created. */
function payment_receipt(int $t, array $p): ?string { return $p['journal_entry_id'] === null ? null : (string) q('SELECT source_reference FROM journal_entries WHERE tenant_id = ? AND id = ?', [$t, $p['journal_entry_id']])->fetchColumn(); }
/** Takes a posted payment out of the books after the provider or bank sent the money back. */
function reverse_payment(int $t, array $day, int $id, string $why, int $maker, int $approver): string
{
    $p = lock_payment($t, $id); need($p['status'] === 'successful' && $p['posted_at'] !== null, 'This payment is not in the books.'); $ref = payment_receipt($t, $p); $GLOBALS['paymentReversal'] = true;
    try { $new = match ($p['purpose']) { 'loan_repayment' => reverse_repayment($t, $day, $ref, $why, $maker, $approver), 'loan_disbursement' => reverse_disbursement($t, $day, $ref, $why, $maker, $approver), default => reverse_receipt($t, $day, $ref, $why, $maker, $approver, true) }; } finally { $GLOBALS['paymentReversal'] = false; }
    q("UPDATE payment_transactions SET status = 'reversed', failure_reason = ? WHERE tenant_id = ? AND id = ?", [mb_substr($why, 0, 255), $t, $id]); payment_step($t, $p, 'reversed', 'manual'); audit('payment.reversed', 'success', ['branch_id' => $p['branch_id'], 'target_type' => 'payment', 'target_id' => $id, 'reason' => $why, 'after' => ['reversal' => $new]]); return $new;
}
/** What the ledger says a provider holds for the institution. */
function held_at_provider(int $t, int $integration): string { return bcadd((string) q("SELECT COALESCE(SUM(l.debit - l.credit),0) FROM journal_lines l JOIN journal_entries j ON j.tenant_id = l.tenant_id AND j.id = l.journal_entry_id AND j.status = 'posted' WHERE l.tenant_id = ? AND l.subledger_type = 'provider' AND l.subledger_id = ?", [$t, $integration])->fetchColumn(), '0', 4); }
/** Money moved from a provider to the bank ("in"), or from the bank to a provider to pay customers ("out"), with what the provider kept. */
function post_provider_move(int $t, array $day, array $x, int $maker, int $approver): string
{
    $i = integration($t, (int) $x['integration']); $bank = one("SELECT * FROM bank_accounts WHERE tenant_id = ? AND id = ? AND is_active = 1", [$t, $x['bank']]); need($i !== null && $bank !== null, 'That bank account or provider is no longer available.'); $date = $day['business_date']; $b = (int) q('SELECT id FROM branches WHERE tenant_id = ? ORDER BY is_head_office DESC, id LIMIT 1', [$t])->fetchColumn(); $in = $x['way'] === 'in'; $all = bcadd($x['amount'], $x['fee'], 4); $ref = tenant_number($t, 'provider_move', 'PS-');
    $j = post_journal($t, ['branch' => $b, 'date' => $date, 'currency' => $day['currency'], 'source' => 'provider_settlement', 'reference' => $ref, 'description' => $i['label'] . ($in ? ' to ' : ' from ') . $bank['bank_name'] . ', ' . $x['note'], 'maker' => $maker, 'approver' => $approver], [[$b, (int) $bank['gl_account_id'], $in ? $x['amount'] : '-' . $all, null, null, null], [$b, settlement_account($t, $i, $date, $b), $in ? '-' . $all : $x['amount'], null, 'provider', (int) $i['id']], [$b, gl_account($t, 'provider.charges', $date, $b), $x['fee'], null, null, null]]);
    audit('payment.settled', 'success', ['branch_id' => $b, 'target_type' => 'journal_entry', 'target_id' => $j, 'after' => ['reference' => $ref, 'amount' => $x['amount'], 'fee' => $x['fee'], 'way' => $x['way']]]); return $ref;
}
/** Payments whose result is due to be asked for. */
function due_payments(int $t, int $limit = 100): array { return array_map('intval', q("SELECT p.id FROM payment_transactions p WHERE p.tenant_id = ? AND ((p.status = 'pending' AND p.next_check_at <= UTC_TIMESTAMP()) OR (p.status = 'successful' AND p.posted_at IS NULL AND p.updated_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 30 MINUTE))) ORDER BY p.next_check_at LIMIT $limit", [$t])->fetchAll(PDO::FETCH_COLUMN)); }

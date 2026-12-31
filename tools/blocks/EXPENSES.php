// Expenses, bills to pay later, repeating expenses and other income.
//
//  * An expense is asked for by one person and approved by another. It enters the books only when someone who may post
//    expenses pays it, or records it as a bill to pay later.
//  * A bill to pay later is owed in the accounts payable account until its payment is posted.
//  * Tax withheld from a supplier is typed in by staff. KUDIX knows no tax rates.
//  * Nothing posted changes. A mistake is reversed, with a second approval.

const EXPENSE_WAYS = ['bank' => 'Bank account', 'cash' => 'Cash', 'mobile_money' => 'Mobile money', 'payable' => 'Record it now and pay later'];
const EXPENSE_EVERY = ['weekly' => 'Every week', 'monthly' => 'Every month', 'quarterly' => 'Every three months', 'annual' => 'Every year'];

function expense_filter(string $scope, string $x = 'x'): array { return $scope === 'own' ? ["$x.created_by = ?", [(int) $GLOBALS['kudixAccount']['id']]] : branch_filter($scope, "$x.branch_id"); }
/** Cash that an expense can be paid from: vaults and petty cash of the branch, and the signed-in person's own open till. */
function expense_cash(int $t, int $branch): array { $me = (int) $GLOBALS['kudixAccount']['id']; return q("SELECT c.id, c.name, c.balance, c.cash_type FROM cash_accounts c WHERE c.tenant_id = ? AND c.branch_id = ? AND c.is_active = 1 AND (c.cash_type IN ('vault','petty_cash') OR (c.cash_type = 'till' AND EXISTS (SELECT 1 FROM tellers l JOIN teller_sessions s ON s.tenant_id = l.tenant_id AND s.teller_id = l.id AND s.status = 'open' WHERE l.tenant_id = c.tenant_id AND l.cash_account_id = c.id AND l.user_id = ?))) ORDER BY c.cash_type, c.name", [$t, $branch, $me])->fetchAll(); }
function expense_banks(int $t): array { return array_column(q('SELECT id, CONCAT(bank_name, \' •••• \', RIGHT(account_number, 4)) AS name FROM bank_accounts WHERE tenant_id = ? AND is_active = 1 ORDER BY bank_name, account_number', [$t])->fetchAll(), 'name', 'id'); }
/** Locks and checks where money comes from or goes to. Returns way, cash account, till session, and the ledger line without its amount. */
function money_place(int $t, array $day, int $branch, string $way, int $cash, int $bank): array
{
    if ($way === 'cash') { need(in_array($cash, array_map('intval', array_column(expense_cash($t, $branch), 'id')), true), 'Choose a vault, petty cash or your own open till at this branch.'); $c = lock_cash($t, $cash); $s = null; if ($c['cash_type'] === 'till') { $s = till_session($t, $cash); need($s !== null && $s['business_date'] === $day['business_date'], 'Your till is not open for today.'); } return ['way' => $way, 'cash' => $c, 'session' => $s, 'bank' => null, 'line' => [(int) $c['branch_id'], (int) $c['gl_account_id'], 'cash_account', $cash]]; }
    if ($way === 'bank') { $b = one('SELECT * FROM bank_accounts WHERE tenant_id = ? AND id = ? AND is_active = 1', [$t, $bank]); need($b !== null, 'Choose a bank account.'); return ['way' => $way, 'cash' => null, 'session' => null, 'bank' => $bank, 'line' => [$branch, (int) $b['gl_account_id'], null, null]]; }
    need($way === 'mobile_money', 'Choose how the money moves.'); return ['way' => $way, 'cash' => null, 'session' => null, 'bank' => null, 'line' => [$branch, gl_account($t, 'provider.settlement', $day['business_date'], $branch), null, null]];
}
/** A ledger line for a place, with a signed amount. */
function place_line(array $place, string $amount): array { [$b, $gl, $kind, $id] = $place['line']; return [$b, $gl, $amount, null, $kind, $id]; }
/** The cash side of a posting, when it is paid in cash. */
function place_cash(int $t, array $place, string $way, string $amount, array $x): void { if ($place['cash'] !== null) { move_cash($t, $place['cash'], $place['session'], $way, $amount, $x); } }

/** Posts an approved expense: paid at once, or recorded as a bill. $r: way, cash, bank. */
function post_expense(int $t, array $day, int $id, array $r): string
{
    $e = one('SELECT e.*, c.name AS category, c.gl_account_id FROM expenses e JOIN expense_categories c ON c.tenant_id = e.tenant_id AND c.id = e.expense_category_id WHERE e.tenant_id = ? AND e.id = ? FOR UPDATE', [$t, $id]); need($e !== null && $e['status'] === 'approved', 'This expense is not approved, or has already been posted.'); $b = (int) $e['branch_id']; $date = $day['business_date']; $net = bcsub($e['amount'], $e['tax_amount'], 4); $me = (int) $GLOBALS['kudixAccount']['id'];
    $q = one("SELECT id FROM approval_requests WHERE tenant_id = ? AND action_code = 'expense.pay' AND subject_id = ? AND status = 'approved' FOR UPDATE", [$t, $id]); need($q !== null, 'This expense has no approval that is still open.');
    $lines = [[$b, (int) $e['gl_account_id'], $e['amount'], null, 'expense', $id, mb_substr($e['description'], 0, 255)]]; if (bccomp($e['tax_amount'], '0', 4) > 0) { $lines[] = [$b, gl_account($t, 'expense.tax', $date, $b), '-' . $e['tax_amount'], null, 'expense_tax', $id]; } $place = null;
    if ($r['way'] === 'payable') { $lines[] = [$b, gl_account($t, 'expense.payable', $date, $b), '-' . $net, null, 'expense_payable', $id]; } else { $place = money_place($t, $day, $b, $r['way'], $r['cash'], $r['bank']); $lines[] = place_line($place, '-' . $net); }
    request_done($t, (int) $q['id']); $j = post_journal($t, ['branch' => $b, 'date' => $date, 'currency' => $e['currency'], 'source' => 'expense', 'reference' => $e['reference'], 'description' => $e['category'] . ': ' . $e['description'], 'maker' => (int) $e['created_by'], 'approver' => (int) $e['approved_by']], $lines);
    if ($place !== null) { place_cash($t, $place, 'out', $net, ['journal' => $j, 'date' => $date, 'type' => 'expense', 'source' => 'expense', 'reference' => $e['reference'], 'notes' => $e['description'], 'maker' => (int) $e['created_by'], 'approver' => (int) $e['approved_by']]); }
    q("UPDATE expenses SET status = 'posted', txn_date = ?, journal_entry_id = ?, posted_by = ?, payment_method = ?, cash_account_id = ?, bank_account_id = ? WHERE tenant_id = ? AND id = ?", [$date, $j, $me, $r['way'], $place['cash']['id'] ?? null, $place['bank'] ?? null, $t, $id]);
    audit('expense.posted', 'success', ['branch_id' => $b, 'target_type' => 'expense', 'target_id' => $id, 'after' => ['reference' => $e['reference'], 'amount' => $e['amount'], 'tax_withheld' => $e['tax_amount'], 'way' => $r['way'], 'journal' => $j]]); return $e['reference'];
}
/** What is still owed on a bill recorded to pay later. */
function bill_owed(int $t, int $id): string { return (string) q("SELECT COALESCE(SUM(l.credit - l.debit),0) FROM journal_lines l JOIN journal_entries j ON j.tenant_id = l.tenant_id AND j.id = l.journal_entry_id AND j.status = 'posted' WHERE l.tenant_id = ? AND l.subledger_type = 'expense_payable' AND l.subledger_id = ?", [$t, $id])->fetchColumn(); }
/** The payment of a bill that is in force, or null. */
function bill_payment(int $t, int $id): ?array { return one("SELECT j.* FROM journal_entries j JOIN journal_lines l ON l.tenant_id = j.tenant_id AND l.journal_entry_id = j.id AND l.subledger_type = 'expense_payable' AND l.subledger_id = ? AND l.debit > 0 WHERE j.tenant_id = ? AND j.source_type = 'expense_payment' AND j.status = 'posted' AND j.reversal_of_id IS NULL AND NOT EXISTS (SELECT 1 FROM journal_entries v WHERE v.tenant_id = j.tenant_id AND v.reversal_of_id = j.id) ORDER BY j.id DESC LIMIT 1", [$id, $t]); }
/** Pays a bill that was recorded earlier. */
function pay_bill(int $t, array $day, int $id, array $r): string
{
    $e = one("SELECT * FROM expenses WHERE tenant_id = ? AND id = ? AND status = 'posted' AND payment_method = 'payable' AND reversal_of_id IS NULL FOR UPDATE", [$t, $id]); need($e !== null, 'This is not a bill waiting for payment.'); $owed = bill_owed($t, $id); need(bccomp($owed, '0', 4) > 0, 'This bill has already been paid.'); $b = (int) $e['branch_id']; $date = $day['business_date']; need($r['way'] !== 'payable', 'Choose how you pay.');
    $place = money_place($t, $day, $b, $r['way'], $r['cash'], $r['bank']); $ref = tenant_number($t, 'receipt_ep', 'EP-'); $gl = (int) q("SELECT gl_account_id FROM journal_lines WHERE tenant_id = ? AND journal_entry_id = ? AND subledger_type = 'expense_payable'", [$t, $e['journal_entry_id']])->fetchColumn(); $by = ['maker' => (int) $e['created_by'], 'approver' => (int) $e['approved_by']];
    $j = post_journal($t, ['branch' => $b, 'date' => $date, 'currency' => $e['currency'], 'source' => 'expense_payment', 'reference' => $ref, 'description' => 'Bill paid ' . $e['reference'] . ': ' . $e['description']] + $by, [[$b, $gl, $owed, null, 'expense_payable', $id], place_line($place, '-' . $owed)]); place_cash($t, $place, 'out', $owed, ['journal' => $j, 'date' => $date, 'type' => 'expense', 'source' => 'expense', 'reference' => $ref, 'notes' => $e['description']] + $by);
    audit('expense.bill_paid', 'success', ['branch_id' => $b, 'target_type' => 'expense', 'target_id' => $id, 'after' => ['reference' => $ref, 'amount' => $owed, 'way' => $r['way'], 'journal' => $j]]); return $ref;
}
/** Puts the cash of a reversed posting back where it came from, or takes it out again. */
function undo_cash(int $t, array $day, string $source, string $ref, int $journal, string $new, string $reason, int $maker, int $approver): void
{
    $row = one('SELECT * FROM cash_transactions WHERE tenant_id = ? AND source_type = ? AND source_reference = ?', [$t, $source, $ref]); if ($row === null) { return; } $c = lock_cash($t, (int) $row['cash_account_id']); $s = null;
    if ($c['cash_type'] === 'till') { $s = till_session($t, (int) $c['id']); need($s !== null && $s['business_date'] === $day['business_date'], $c['name'] . ' must be open, because the cash goes back through the same till.'); }
    move_cash($t, $c, $s, $row['direction'] === 'in' ? 'out' : 'in', $row['amount'], ['journal' => $journal, 'date' => $day['business_date'], 'type' => $row['txn_type'], 'source' => $source, 'reference' => $new, 'maker' => $maker, 'approver' => $approver, 'reversal_of' => (int) $row['id'], 'reason' => $reason]);
}
/** Reverses the payment of a bill ($payment), or a whole expense. */
function reverse_expense(int $t, array $day, int $id, ?string $payment, string $reason, int $maker, int $approver): string
{
    $e = one('SELECT * FROM expenses WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($e !== null && $e['status'] === 'posted' && $e['reversal_of_id'] === null, 'This expense cannot be reversed.'); $date = $day['business_date']; $paid = $e['payment_method'] === 'payable' ? bill_payment($t, $id) : null; $new = tenant_number($t, 'receipt_rv', 'RV-');
    if ($payment !== null) { need($paid !== null && $paid['source_reference'] === $payment, 'That payment has already been reversed.'); $j = reverse_journal($t, (int) $paid['id'], $date, $new, $reason, $maker, $approver); undo_cash($t, $day, 'expense', $payment, $j, $new, $reason, $maker, $approver); audit('expense.payment_reversed', 'success', ['branch_id' => $e['branch_id'], 'target_type' => 'expense', 'target_id' => $id, 'reason' => $reason, 'after' => ['payment' => $payment, 'reversal' => $new, 'journal' => $j]]); return $new; }
    need($paid === null, 'This bill has been paid. Reverse the payment first.'); $j = reverse_journal($t, (int) $e['journal_entry_id'], $date, $new, $reason, $maker, $approver); undo_cash($t, $day, 'expense', $e['reference'], $j, $new, $reason, $maker, $approver);
    q("INSERT INTO expenses (tenant_id, branch_id, reference, txn_date, currency, amount, status, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, expense_category_id, vendor_id, description, tax_amount, payment_method, cash_account_id, bank_account_id) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?, UTC_TIMESTAMP(), ?,?,?,?,?,?,?,?,?)", [$t, $e['branch_id'], $new, $date, $e['currency'], $e['amount'], $j, $id, $reason, $maker, $approver, $GLOBALS['kudixAccount']['id'], 'Reversal of ' . $e['reference'], $e['expense_category_id'], $e['vendor_id'], $e['description'], $e['tax_amount'], $e['payment_method'], $e['cash_account_id'], $e['bank_account_id']]);
    q("UPDATE expenses SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $id]); audit('expense.reversed', 'success', ['branch_id' => $e['branch_id'], 'target_type' => 'expense', 'target_id' => $id, 'reason' => $reason, 'after' => ['reversal' => $new, 'journal' => $j]]); return $new;
}
/** Books approved other income. */
function post_income(int $t, array $day, int $id, int $approver): string
{
    $i = one("SELECT * FROM other_income WHERE tenant_id = ? AND id = ? AND status = 'pending_approval' FOR UPDATE", [$t, $id]); need($i !== null, 'This income is no longer waiting.'); $b = (int) $i['branch_id']; $date = $day['business_date']; $maker = (int) $i['created_by']; $gl = one("SELECT id FROM gl_accounts WHERE tenant_id = ? AND id = ? AND is_active = 1 AND account_type = 'income'", [$t, $i['gl_account_id']]); need($gl !== null, 'The income account has been switched off.');
    if ($i['payment_method'] === 'cash') { $c = lock_cash($t, (int) $i['cash_account_id']); $place = ['way' => 'cash', 'cash' => $c, 'session' => null, 'bank' => null, 'line' => [(int) $c['branch_id'], (int) $c['gl_account_id'], 'cash_account', (int) $c['id']]]; need($c['cash_type'] !== 'till', 'Cash income goes into a vault or petty cash.'); } else { $place = money_place($t, $day, $b, $i['payment_method'], 0, (int) $i['bank_account_id']); }
    $j = post_journal($t, ['branch' => $b, 'date' => $date, 'currency' => $i['currency'], 'source' => 'other_income', 'reference' => $i['reference'], 'description' => $i['description'], 'maker' => $maker, 'approver' => $approver], [place_line($place, $i['amount']), [$b, (int) $i['gl_account_id'], '-' . $i['amount'], null, 'other_income', $id]]); place_cash($t, $place, 'in', $i['amount'], ['journal' => $j, 'date' => $date, 'type' => 'other_income', 'source' => 'other_income', 'reference' => $i['reference'], 'notes' => $i['description'], 'maker' => $maker, 'approver' => $approver]);
    q("UPDATE other_income SET status = 'posted', txn_date = ?, journal_entry_id = ?, approved_by = ?, approved_at = UTC_TIMESTAMP(), posted_by = ? WHERE tenant_id = ? AND id = ?", [$date, $j, $approver, $GLOBALS['kudixAccount']['id'], $t, $id]); audit('other_income.posted', 'success', ['branch_id' => $b, 'target_type' => 'other_income', 'target_id' => $id, 'after' => ['reference' => $i['reference'], 'amount' => $i['amount'], 'journal' => $j]]); return $i['reference'];
}
function reverse_income(int $t, array $day, int $id, string $reason, int $maker, int $approver): string
{
    $i = one('SELECT * FROM other_income WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($i !== null && $i['status'] === 'posted' && $i['reversal_of_id'] === null, 'This income cannot be reversed.'); $new = tenant_number($t, 'receipt_rv', 'RV-'); $j = reverse_journal($t, (int) $i['journal_entry_id'], $day['business_date'], $new, $reason, $maker, $approver); undo_cash($t, $day, 'other_income', $i['reference'], $j, $new, $reason, $maker, $approver);
    q("INSERT INTO other_income (tenant_id, branch_id, reference, txn_date, currency, amount, status, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, description, gl_account_id, payer_name, payment_method, cash_account_id, bank_account_id) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?, UTC_TIMESTAMP(), ?,?,?,?,?,?,?,?)", [$t, $i['branch_id'], $new, $day['business_date'], $i['currency'], $i['amount'], $j, $id, $reason, $maker, $approver, $GLOBALS['kudixAccount']['id'], 'Reversal of ' . $i['reference'], $i['description'], $i['gl_account_id'], $i['payer_name'], $i['payment_method'], $i['cash_account_id'], $i['bank_account_id']]);
    q("UPDATE other_income SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $id]); audit('other_income.reversed', 'success', ['branch_id' => $i['branch_id'], 'target_type' => 'other_income', 'target_id' => $id, 'reason' => $reason, 'after' => ['reversal' => $new, 'journal' => $j]]); return $new;
}
/** The next date of a repeating expense. The last day of a month stays the last day. */
function next_expense_date(string $every, string $date): string
{
    if ($every === 'weekly') { return (new DateTimeImmutable($date))->modify('+7 days')->format('Y-m-d'); } $d = new DateTimeImmutable($date); $m = $d->modify('first day of this month')->modify('+' . ['monthly' => 1, 'quarterly' => 3, 'annual' => 12][$every] . ' months'); $last = (int) $m->format('t');
    return $m->setDate((int) $m->format('Y'), (int) $m->format('n'), $d->format('j') === $d->format('t') ? $last : min((int) $d->format('j'), $last))->format('Y-m-d');
}
/** Writes a draft for every repeating expense that is due. Staff check it and send it for approval. */
function prepare_expenses(int $t, array $day, string $upto): int
{
    $n = 0; $at = [];
    foreach (q('SELECT * FROM recurring_expenses WHERE tenant_id = ? AND is_active = 1 AND next_due_on <= ? AND (ends_on IS NULL OR next_due_on <= ends_on) ORDER BY id FOR UPDATE', [$t, $upto])->fetchAll() as $r) {
        for ($due = $r['next_due_on'], $i = 0; $due <= $upto && ($r['ends_on'] === null || $due <= $r['ends_on']) && $i < 60; $i++) {
            q("INSERT INTO expenses (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, created_by, notes, expense_category_id, vendor_id, recurring_expense_id, description) VALUES (?,?,?,?,?,?, 'initiated', 'system', ?,?,?,?,?,?)", [$t, $r['branch_id'], tenant_number($t, 'expense', 'EX-'), $due, $r['currency'], $r['amount'], $r['created_by'], 'Due ' . $due, $r['expense_category_id'], $r['vendor_id'], $r['id'], $r['description']]); $n++; $at[(int) $r['branch_id']] = ($at[(int) $r['branch_id']] ?? 0) + 1; $due = next_expense_date($r['frequency'], $due);
        }
        q('UPDATE recurring_expenses SET next_due_on = ?, is_active = ? WHERE tenant_id = ? AND id = ?', [$due, $r['ends_on'] === null || $due <= $r['ends_on'] ? 1 : 0, $t, $r['id']]);
    }
    foreach ($at as $b => $c) { notify_holders($t, ['expenses.create'], $b, $c === 1 ? 'A repeating expense is due' : "$c repeating expenses are due", 'Check each one and send it for approval.', 'expenses.php?status=initiated'); } return $n;
}

// Maker-checker requests. One person asks, another decides. The database refuses a decision by the maker,
// except below the amount an institution has allowed in Settings; every such use is marked. Cash transfers never have that exception.
// Under Rules an institution can ask for up to three approvals, each by a role, from an amount on.

// Action => [name, permission the approver needs, carried out as soon as it is approved]
const ACCOUNTING_ACTIONS = ['journal.post', 'journal.reversal', 'provision.run', 'period.year_end']; // decided by accounting staff with the permission named below alone
const APPROVAL_ACTIONS = [
    'savings.deposit' => ['Deposit above limit', 'savings_transactions.approve', false], 'savings.withdrawal' => ['Withdrawal above limit', 'savings_transactions.approve', false],
    'savings.transfer' => ['Transfer', 'savings_transactions.approve', true], 'savings.charge' => ['Charge', 'savings_transactions.approve', true], 'savings.reversal' => ['Reversal', 'savings_transactions.approve', true],
    'savings.open' => ['New savings account', 'savings_accounts.approve', true], 'savings.close' => ['Close savings account', 'savings_accounts.approve', false],
    'cash.vault_in' => ['Opening cash of a vault', 'cash.approve', true], 'cash.bank_withdrawal' => ['Cash from the bank to a vault', 'cash.approve', true], 'cash.bank_deposit' => ['Cash from a vault to the bank', 'cash.approve', true], 'cash.vault_to_till' => ['Cash from a vault to a till', 'cash.approve', true], 'cash.till_to_vault' => ['Cash from a till to a vault', 'teller_sessions.approve', true], 'cash.till_to_till' => ['Cash from till to till', 'teller_sessions.approve', true], 'cash.vault_to_vault' => ['Cash from vault to vault', 'cash.approve', true], 'cash.branch_transfer' => ['Cash to another branch', 'cash.approve', true], 'cash.transfer_reversal' => ['Reversal of a cash transfer', 'cash.approve', true],
    'agent.open' => ['New agent', 'agents.approve', true], 'agent.withdrawal' => ['Withdrawal at an agent', 'savings_transactions.approve', false], 'agent.settlement' => ['Agent settlement', 'agent_settlements.approve', false], 'agent.commission' => ['Agent commission', 'agent_settlements.approve', true], 'agent.settlement_reversal' => ['Reversal of an agent settlement', 'agent_settlements.approve', true],
    'susu.payout' => ['Susu payout', 'susu_payouts.approve', false], 'susu.collection_reversal' => ['Reversal of a susu contribution', 'susu_collections.approve', true], 'susu.payout_reversal' => ['Reversal of a susu payout', 'susu_payouts.approve', true], 'susu.remittance_reversal' => ['Reversal of a cash handover', 'remittances.approve', true],
    'loan.repayment' => ['Loan repayment', 'loans.approve', false], 'loan.gf_repayment' => ['Loan paid from the guaranteed fund', 'savings_transactions.approve', true], 'loan.charge' => ['Loan charge', 'loans.approve', true], 'loan.restructure' => ['Change of loan schedule', 'loans.approve', true], 'loan.write_off' => ['Loan write-off', 'loans.approve', true],
    'loan.repayment_reversal' => ['Reversal of a loan repayment', 'loans.approve', true], 'loan.disbursement_reversal' => ['Reversal of a loan payout', 'loans.approve', true], 'loan.charge_reversal' => ['Reversal of a loan charge', 'loans.approve', true],
    'journal.post' => ['Accounting entry', 'journals.approve', true], 'journal.reversal' => ['Reversal of an accounting entry', 'journals.approve', true], 'provision.run' => ['Loan provisions', 'journals.approve', true], 'period.year_end' => ['Year-end closing', 'periods.close', true],
    'fixed_deposit.open' => ['New fixed deposit', 'fixed_deposits.approve', false], 'fixed_deposit.payout' => ['Fixed deposit payout', 'fixed_deposits.approve', false], 'fixed_deposit.renew' => ['Fixed deposit renewal', 'fixed_deposits.approve', true], 'fixed_deposit.break' => ['Early fixed deposit withdrawal', 'fixed_deposits.approve', false], 'fixed_deposit.reversal' => ['Reversal of a fixed deposit receipt', 'fixed_deposits.approve', true],
    'expense.pay' => ['Expense', 'expenses.approve', false], 'expense.reversal' => ['Reversal of an expense', 'expenses.approve', true], 'income.record' => ['Other income', 'other_income.approve', true], 'income.reversal' => ['Reversal of other income', 'other_income.approve', true],
    'payment.payout' => ['Payment to a customer', 'payments.approve', false], 'payment.reversal' => ['Payment sent back', 'payments.approve', true], 'payment.settlement' => ['Money between provider and bank', 'payments.approve', true],
    'savings.interest' => ['Interest correction', 'savings_transactions.approve', true], 'cash.collector_loss' => ['Collection cash lost', 'cash.approve', true],
];

/** True when the staff member and the customer share a phone number or email address, or the staff member's customer record is a member. */
function is_own_customer(int $t, int $userId, int $customerId): bool
{
    return one('SELECT u.id FROM users u JOIN customers c ON c.tenant_id = u.tenant_id AND (c.id = ? OR c.id IN (SELECT m.member_customer_id FROM customer_members m WHERE m.tenant_id = ? AND m.customer_id = ? AND m.left_on IS NULL)) WHERE u.tenant_id = ? AND u.id = ? AND ((u.phone IS NOT NULL AND u.phone IN (c.phone, c.alt_phone)) OR (u.email IS NOT NULL AND u.email = c.email)) LIMIT 1', [$customerId, $t, $customerId, $t, $userId]) !== null;
}
/** Actions that nobody may ever approve for themselves, whatever Settings allow. */
function never_own(string $action): bool { return str_starts_with($action, 'cash.') && $action !== 'cash.collector_loss'; }
/** How many approvals an action needs, and by which role each: a list of role IDs, null for any role with the right. */
function approval_levels(int $t, string $action, int $branch, ?string $amount): array
{
    $d = (string) q('SELECT business_date FROM tenant_settings WHERE tenant_id = ?', [$t])->fetchColumn(); $n = $amount ?? '0';
    $p = one('SELECT * FROM approval_policies WHERE tenant_id = ? AND action_code = ? AND is_active = 1 AND (branch_id IS NULL OR branch_id = ?) AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) AND min_amount <= ? AND (max_amount IS NULL OR max_amount >= ?) ORDER BY branch_id IS NULL, min_amount DESC, id DESC LIMIT 1', [$t, $action, $branch, $d, $d, $n, $n]);
    return $p === null ? [null] : array_map(static fn($x) => $x === null ? null : (int) $x, array_slice([$p['level1_role_id'], $p['level2_role_id'], $p['level3_role_id']], 0, (int) $p['required_levels']));
}
/** The role that must give the approval a request waits for now, or null for any role with the right. */
function level_role(array $r): ?int { $v = (json_decode((string) $r['payload'], true) ?: [])['levels'][(int) $r['current_level'] - 1] ?? null; return $v === null ? null : (int) $v; }
/** The permissions for the approval that is due now. A role named under Rules stands for the permission of the action itself. */
function level_needs(array $r): array { return level_role($r) === null ? approval_needs($r['action_code']) : ['approvals.approve']; }
function has_role(int $t, int $user, int $role): bool { return one('SELECT id FROM user_roles WHERE tenant_id = ? AND user_id = ? AND role_id = ? AND (valid_from IS NULL OR valid_from <= UTC_DATE()) AND (valid_to IS NULL OR valid_to >= UTC_DATE()) LIMIT 1', [$t, $user, $role]) !== null; }
/** The people who can give the approval a request waits for now. */
function level_people(int $t, array $r): array
{
    $ids = array_values(array_diff(holders($t, level_needs($r), (int) $r['branch_id']), [(int) $r['requested_by']])); $role = level_role($r); if ($role !== null) { $ids = array_values(array_filter($ids, static fn($u) => has_role($t, $u, $role))); }
    return (int) $r['current_level'] > 1 ? array_values(array_diff($ids, array_map('intval', q('SELECT decided_by FROM approval_decisions WHERE tenant_id = ? AND request_id = ?', [$t, $r['id']])->fetchAll(PDO::FETCH_COLUMN)))) : $ids;
}
/** The permissions a person needs, for every branch of the request, to decide it. */
function approval_needs(string $action): array { return in_array($action, ACCOUNTING_ACTIONS, true) ? [APPROVAL_ACTIONS[$action][1]] : ['approvals.approve', APPROVAL_ACTIONS[$action][1]]; }
/** Why the signed-in person cannot decide a request, or null when they can. */
function approval_block(int $t, array $r): ?string
{
    if (!isset(APPROVAL_ACTIONS[$r['action_code']])) { return 'This type of request is handled on its own page.'; } $me = $GLOBALS['kudixAccount'];
    $other = $r['subject_type'] === 'journal_entry' ? array_map('intval', q('SELECT DISTINCT branch_id FROM journal_lines WHERE tenant_id = ? AND journal_entry_id = ?', [$t, $r['subject_id']])->fetchAll(PDO::FETCH_COLUMN)) : [];
    $role = level_role($r); foreach (level_needs($r) as $perm) { $s = $me['permissions'][$perm] ?? null; if ($s === null || $s === 'own' || ($s === 'branch' && array_diff([(int) $r['branch_id'], ...$other], my_branches()) !== [])) { return 'Your role cannot decide this request.'; } }
    if ($role !== null && !has_role($t, (int) $me['id'], $role)) { return 'This approval is given by: ' . q('SELECT name FROM roles WHERE tenant_id = ? AND id = ?', [$t, $role])->fetchColumn() . '.'; }
    if ((int) $r['current_level'] > 1 && one('SELECT id FROM approval_decisions WHERE tenant_id = ? AND request_id = ? AND decided_by = ?', [$t, $r['id'], $me['id']]) !== null) { return 'You already approved this. The next approval is given by someone else.'; }
    if ((int) $r['requested_by'] === (int) $me['id'] && never_own($r['action_code'])) { return 'Someone else must decide your request.'; }
    if ((int) $r['requested_by'] === (int) $me['id']) { $set = one('SELECT allow_self_approval, self_approval_max FROM tenant_settings WHERE tenant_id = ?', [$t]); if (!$set['allow_self_approval'] || $r['amount'] === null || bccomp($r['amount'], (string) $set['self_approval_max'], 4) > 0) { return 'Someone else must decide your request.'; } }
    return null;
}
/** Names of the people who can decide a request, in words. Empty when nobody can. */
function approver_names(int $t, array $r, int $max = 3): string
{
    if (!isset(APPROVAL_ACTIONS[$r['action_code']])) { return ''; } $ids = level_people($t, $r); if ($ids === []) { return ''; }
    $names = q('SELECT full_name FROM users WHERE tenant_id = ? AND id IN (' . implode(',', array_fill(0, count($ids), '?')) . ') ORDER BY full_name', [$t, ...$ids])->fetchAll(PDO::FETCH_COLUMN); $more = count($names) - $max; $names = $more > 0 ? [...array_slice($names, 0, $max), $more . ($more === 1 ? ' other' : ' others')] : $names; $last = array_pop($names);
    return $names === [] ? $last : implode(', ', $names) . ' or ' . $last;
}
/** The next step of a waiting request: a button for someone who can decide it, otherwise the people it waits for. */
function approval_step(int $t, array $r): string
{
    if ($r['status'] !== 'pending') { return ''; } if (approval_block($t, $r) === null) { return '<a class="btn btn-sm btn-primary" href="approvals.php?id=' . (int) $r['id'] . '">Approve or reject</a>'; }
    $who = approver_names($t, $r); return '<small class="k-wait">' . ($who !== '' ? 'Waiting for ' . e($who) : 'Nobody can approve this yet. An administrator must give someone that right under Roles.') . '</small>';
}
/** Waiting requests that the signed-in person can decide, oldest first. No list of actions means every kind. */
function approvals_for_me(int $t, ?array $actions = null, int $max = 5): array
{
    $actions ??= array_keys(APPROVAL_ACTIONS); $actions = array_values(array_filter($actions, static fn($a) => array_filter(approval_needs($a), 'can') === approval_needs($a))); if ($actions === []) { return []; }
    $r = []; foreach (q("SELECT r.*, u.full_name FROM approval_requests r JOIN users u ON u.tenant_id = r.tenant_id AND u.id = r.requested_by WHERE r.tenant_id = ? AND r.status = 'pending' AND (r.expires_at IS NULL OR r.expires_at > UTC_TIMESTAMP()) AND r.action_code IN (" . implode(',', array_fill(0, count($actions), '?')) . ') ORDER BY r.id LIMIT 200', [$t, ...$actions]) as $x) { if (approval_block($t, $x) === null) { $r[] = $x; if (count($r) >= $max) { break; } } } return $r;
}
/** One loan application that waits for this person. */
function loan_to_decide(array $r, string $currency): string { return '<li class="is-violet"><i class="fa-solid fa-file-signature" aria-hidden="true"></i><span>' . ($r['group_loan_id'] !== null ? 'Group loan for ' : 'Loan for ') . e($r['display_name']) . '<small>' . e(($r['group_loan_id'] !== null ? $r['members'] . ((int) $r['members'] === 1 ? ' member, ' : ' members, ') : '') . $r['product'] . ', ' . $r['application_number'] . ', asked by ' . ($r['maker'] ?? '-') . ($r['submitted_at'] !== null ? ', ' . local_time($r['submitted_at']) : '')) . '</small></span><strong>' . e(money($r['requested_amount'], $currency)) . '</strong><a class="btn btn-sm btn-primary" href="' . ($r['group_loan_id'] !== null ? 'group_loan.php?id=' . (int) $r['group_loan_id'] : 'loan_application.php?id=' . (int) $r['id'] . '&amp;view=decisions') . '">Approve or reject</a></li>'; }
/** A panel with the requests this person can decide. Nothing is shown when there are none. */
function approvals_panel(int $t, ?array $actions = null): void
{
    $rows = approvals_for_me($t, $actions, 6); $loans = $actions === null ? loans_to_decide($t) : []; if ($rows === [] && $loans === []) { return; } $more = count($rows) > 5 || count($loans) > 5; $cur = (string) q('SELECT currency FROM tenant_settings WHERE tenant_id = ?', [$t])->fetchColumn();
    echo '<section class="k-panel k-panel-note" data-live="decide"><div class="k-panel-head"><h2>Waiting for your decision</h2><a href="approvals.php">All requests</a></div><ul class="k-rows">' . implode('', array_map(static fn($r) => loan_to_decide($r, $cur), array_slice($loans, 0, 5)));
    foreach (array_slice($rows, 0, 5) as $r) { echo '<li class="is-violet"><i class="fa-solid fa-circle-check" aria-hidden="true"></i><span>' . e($r['summary']) . '<small>' . e(APPROVAL_ACTIONS[$r['action_code']][0] . ', asked by ' . $r['full_name'] . ', ' . local_time($r['created_at'])) . '</small></span>' . ($r['amount'] !== null && bccomp($r['amount'], '0', 4) > 0 ? '<strong>' . e(money($r['amount'], $cur)) . '</strong>' : '') . '<a class="btn btn-sm btn-primary" href="approvals.php?id=' . (int) $r['id'] . '">Approve or reject</a></li>'; }
    echo '</ul>' . ($more ? '<p class="form-text mb-0">The oldest five of each kind are shown.</p>' : '') . '</section>';
}
/** Records a request. No amount means that a second person must always decide it; the database enforces this too. */
function request_approval(int $t, int $branch, string $action, string $subject, int $subjectId, ?string $amount, string $summary, array $payload): int
{
    need(one("SELECT id FROM approval_requests WHERE tenant_id = ? AND action_code = ? AND subject_type = ? AND subject_id = ? AND status = 'pending' AND requested_by = ? AND amount <=> ?", [$t, $action, $subject, $subjectId, $GLOBALS['kudixAccount']['id'], $amount]) === null, 'The same request is already waiting for approval.');
    $number = tenant_number($t, 'approval', 'AP-'); $levels = approval_levels($t, $action, $branch, $amount); if (count($levels) > 1 || $levels[0] !== null) { $payload['levels'] = $levels; }
    q('INSERT INTO approval_requests (tenant_id, branch_id, request_number, action_code, subject_type, subject_id, amount, summary, required_levels, payload, requested_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)', [$t, $branch, $number, $action, $subject, $subjectId, $amount, mb_substr($summary, 0, 255), count($levels), json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE), $GLOBALS['kudixAccount']['id']]);
    $id = (int) $GLOBALS['db']->lastInsertId();
    audit('approval.requested', 'success', ['branch_id' => $branch, 'target_type' => 'approval_request', 'target_id' => $id, 'after' => ['number' => $number, 'action' => $action, 'amount' => $amount, 'summary' => $summary]]);
    foreach (level_people($t, one('SELECT * FROM approval_requests WHERE tenant_id = ? AND id = ?', [$t, $id])) as $u) { notify_user($t, $u, 'Approval needed: ' . APPROVAL_ACTIONS[$action][0], mb_substr($summary, 0, 255), 'approvals.php?id=' . $id); }
    return $id;
}
/** Marks an approved request as carried out, so that it can never be used again. */
function request_done(int $t, int $id): void
{
    need(q("UPDATE approval_requests SET status = 'executed', executed_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND id = ? AND status = 'approved'", [$t, $id])->rowCount() === 1, 'This request has already been used or is not approved.');
}
/** Who approved a request, for the transaction record. */
function approver_of(int $t, int $request): ?int { $v = q("SELECT decided_by FROM approval_decisions WHERE tenant_id = ? AND request_id = ? AND decision = 'approved' ORDER BY level_no DESC LIMIT 1", [$t, $request])->fetchColumn(); return $v === false ? null : (int) $v; }
/** A second person must confirm. Returns true when the institution's own-approval allowance was used instead. */
function second_person(array $day, int $maker, string $amount, string $message): bool
{
    if ($maker !== (int) $GLOBALS['kudixAccount']['id']) { return false; }
    need($day['allow_self_approval'] && bccomp($amount, (string) $day['self_approval_max'], 4) <= 0, $message); return true;
}

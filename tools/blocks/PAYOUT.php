// Who may pay out an approved loan, and the way to it wherever the loan is listed. loan.php checks everything again when it pays.

/** The staff who may pay out this loan now: [user => name]. Not the person who approved it, nor who applied unless the rules allow it, nor the borrower. */
function loan_payers(int $t, array $l): array
{
    static $set = null, $may = []; $set ??= one('SELECT business_date, allow_self_approval, self_approval_max FROM tenant_settings WHERE tenant_id = ?', [$t]); $b = (int) $l['branch_id']; $ids = $may[$b] ??= holders($t, ['loans.disburse'], $b); if ($ids === []) { return []; }
    if (!($set['allow_self_approval'] && bccomp($l['principal_amount'], (string) $set['self_approval_max'], 4) <= 0)) {
        $not = [(int) q("SELECT decided_by FROM loan_approvals WHERE tenant_id = ? AND loan_application_id = ? AND decision = 'approved' ORDER BY id DESC LIMIT 1", [$t, $l['loan_application_id']])->fetchColumn()];
        if (policy($t, 'loan.payout_by_applicant', (string) $set['business_date']) !== '1') { $not[] = (int) q('SELECT created_by FROM loan_applications WHERE tenant_id = ? AND id = ?', [$t, $l['loan_application_id']])->fetchColumn(); }
        $ids = array_values(array_diff($ids, $not)); if ($ids === []) { return []; }
    }
    return array_column(q('SELECT u.id, u.full_name FROM users u JOIN customers c ON c.tenant_id = u.tenant_id AND c.id = ? WHERE u.tenant_id = ? AND u.id IN (' . implode(',', $ids) . ') AND NOT (COALESCE(u.phone IN (c.phone, c.alt_phone), 0) OR COALESCE(u.email = c.email, 0)) ORDER BY u.full_name', [$l['customer_id'], $t])->fetchAll(), 'full_name', 'id');
}
/** Where the money for loans of a branch can come from: [value => label]. The own till, a vault for whoever also moves or approves cash, and the bank accounts. */
function payout_sources(int $t, int $branch, ?array $teller): array
{
    $o = $teller !== null && bccomp((string) ($teller['withdrawal_limit'] ?? '1'), '0', 4) > 0 ? ['cash' => 'Cash from my till'] : []; $wide = static fn(string $p): bool => ($s = $GLOBALS['kudixAccount']['permissions'][$p] ?? null) === 'tenant' || ($s === 'branch' && in_array($branch, my_branches(), true));
    if ($wide('cash.transfer') || $wide('cash.approve')) { foreach (q("SELECT id, name, balance, currency FROM cash_accounts WHERE tenant_id = ? AND branch_id = ? AND cash_type = 'vault' AND is_active = 1 ORDER BY name", [$t, $branch]) as $v) { $o['vault:' . $v['id']] = 'Cash from ' . $v['name'] . ', holds ' . money($v['balance'], $v['currency']); } }
    foreach (q('SELECT id, bank_name, account_number FROM bank_accounts WHERE tenant_id = ? AND is_active = 1 AND (branch_id IS NULL OR branch_id = ?) ORDER BY bank_name, id', [$t, $branch]) as $b) { $o['bank:' . $b['id']] = 'Bank transfer from ' . $b['bank_name'] . ' ' . mask_account($b['account_number']); }
    return isset($b) ? $o : $o + ['bank' => 'Bank transfer'];
}
/** Reads the chosen source. Returns [method, till or locked vault or null, bank account ID]. Call it inside the transaction, before the loan is locked. */
function payout_from(int $t, array $day, int $branch, ?array $teller, string $choice): array
{
    if ($choice === 'savings') { return ['savings', null, 0]; } if ($choice === 'cash') { return ['cash', my_till($t, $day), 0]; } if ($choice === 'bank') { return ['bank', null, 0]; }
    need(isset(payout_sources($t, $branch, $teller)[$choice]), 'Choose where the money comes from.'); [$kind, $id] = explode(':', $choice . ':');
    return $kind === 'vault' ? ['cash', ['cash' => lock_cash($t, (int) $id), 'session' => null, 'teller' => null], 0] : ['bank', null, (int) $id];
}
/** Who can do it, in words: up to four names, for more people their roles. */
function payer_names(int $t, array $who): string
{
    if ($who === []) { return 'nobody yet. Ask the General Manager'; } if (count($who) <= 4) { return implode(', ', $who); }
    $roles = q('SELECT DISTINCT o.name FROM user_roles r JOIN roles o ON o.tenant_id = r.tenant_id AND o.id = r.role_id AND o.is_active = 1 JOIN role_permissions x ON x.tenant_id = o.tenant_id AND x.role_id = o.id JOIN permissions p ON p.id = x.permission_id AND p.code = \'loans.disburse\' WHERE r.tenant_id = ? AND r.user_id IN (' . implode(',', array_map('intval', array_keys($who))) . ') ORDER BY o.name', [$t])->fetchAll(PDO::FETCH_COLUMN);
    return 'any other ' . implode(' or ', array_map('mb_strtolower', $roles));
}
/** For a loan that waits to be paid out: the button, or who can do it. */
function payout_way(int $t, array $l): string
{
    if ($l['status'] !== 'pending_disbursement') { return ''; } $who = loan_payers($t, $l);
    return isset($who[(int) $GLOBALS['kudixAccount']['id']]) ? '<a class="btn btn-primary btn-sm" href="loan.php?id=' . (int) $l['id'] . '#payout">Pay out</a>' : '<small>Can pay it out: ' . e(payer_names($t, $who)) . '</small>';
}

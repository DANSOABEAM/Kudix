// Groups. Each member who borrows has a loan of their own: an own amount, an own guaranteed fund and own repayments, all in the member's own accounts.
// The group applies as one, pays the processing and application fee into its own loan repayment account, and gets no new loan while any member still owes.

/** The people in a group now, by customer id, with their guaranteed fund. */
function group_members(int $t, int $group): array
{
    return array_column(q("SELECT m.id AS row_id, m.member_role, m.is_signatory, m.joined_on, c.id, c.display_name, c.customer_number, c.phone, c.status, c.kyc_status, c.loan_account_number, c.branch_id, c.area_id, c.assigned_officer_id, a.id AS gf_id, a.account_number AS gf_number, a.status AS gf_status, COALESCE(a.ledger_balance, 0) AS gf, IF(a.status = 'active', GREATEST(a.ledger_balance - a.hold_amount, 0), 0) AS gf_free
        FROM customer_members m JOIN customers c ON c.tenant_id = m.tenant_id AND c.id = m.member_customer_id LEFT JOIN savings_accounts a ON a.id = (SELECT x.id FROM savings_accounts x JOIN savings_products p ON p.tenant_id = x.tenant_id AND p.id = x.savings_product_id AND p.is_guarantee_fund = 1 WHERE x.tenant_id = c.tenant_id AND x.customer_id = c.id ORDER BY x.status = 'closed', x.id LIMIT 1)
        WHERE m.tenant_id = ? AND m.customer_id = ? AND m.left_on IS NULL ORDER BY c.display_name, c.id", [$t, $group])->fetchAll(), null, 'id');
}
/** Every loan on which these customers still owe money, by customer id. $but leaves out the loans of one group loan. */
function still_owing(int $t, array $ids, string $today, int $but = 0): array
{
    $ids = array_values(array_unique(array_map('intval', $ids))); if ($ids === []) { return []; } $out = [];
    foreach (q("SELECT l.id, l.customer_id, l.loan_number, l.status, l.days_overdue, l.arrears_amount, a.group_loan_id, IF(l.status = 'written_off', (SELECT COALESCE(SUM(w.amount),0) FROM loan_write_offs w WHERE w.tenant_id = l.tenant_id AND w.loan_id = l.id AND w.status = 'posted') - (SELECT COALESCE(SUM(r.amount),0) FROM loan_repayments r WHERE r.tenant_id = l.tenant_id AND r.loan_id = l.id AND r.repayment_type = 'recovery' AND r.status = 'posted' AND r.reversal_of_id IS NULL), l.principal_outstanding + l.interest_outstanding + l.fees_outstanding + l.penalty_outstanding) AS owed,
            IF(l.status = 'written_off', 0, (SELECT COALESCE(SUM(i.principal_due + i.interest_due + i.fees_due + i.penalty_due - i.principal_paid - i.interest_paid - i.fees_paid - i.penalty_paid),0) FROM loan_schedules s JOIN loan_schedule_items i ON i.tenant_id = s.tenant_id AND i.loan_schedule_id = s.id WHERE s.tenant_id = l.tenant_id AND s.loan_id = l.id AND s.is_current = 1 AND i.due_date <= ?)) AS due
        FROM loans l LEFT JOIN loan_applications a ON a.tenant_id = l.tenant_id AND a.id = l.loan_application_id WHERE l.tenant_id = ? AND l.customer_id IN (" . implode(',', $ids) . ") AND l.status IN ('active','in_arrears','written_off') AND NOT (a.group_loan_id <=> ?) ORDER BY l.status = 'written_off', l.id", [$today, $t, $but]) as $l) { if (bccomp($l['owed'], '0', 4) > 0) { $out[(int) $l['customer_id']][] = $l; } }
    return $out;
}
function owing_total(array $loans, string $what = 'owed'): string { $s = '0'; foreach ($loans as $l) { $s = bcadd($s, (string) $l[$what], 4); } return $s; }
/** Why a group cannot get a loan now, in sentences. Empty when it can apply. $but is the group loan being worked on. */
function group_stops(int $t, array $group, array $members, string $today, string $currency, int $but = 0): array
{
    $stop = []; $owes = still_owing($t, [(int) $group['id'], ...array_keys($members)], $today, $but); if (!in_array($group['status'], ['active', 'pending'], true)) { $stop[] = 'This group is ' . $group['status'] . '.'; } if ($members === []) { $stop[] = 'The group has no members yet. Add them first.'; }
    foreach ([(int) $group['id'] => ['display_name' => 'The group itself']] + $members as $id => $m) { if (isset($owes[$id])) { $stop[] = $m['display_name'] . ' still owes ' . money(owing_total($owes[$id]), $currency) . ' on loan ' . implode(', ', array_column($owes[$id], 'loan_number')) . '.'; } }
    foreach (q("SELECT g.id, g.reference, g.status FROM group_loans g WHERE g.tenant_id = ? AND g.customer_id = ? AND g.id <> ? AND (g.status = 'in_review' OR (g.status = 'approved' AND EXISTS (SELECT 1 FROM loan_applications a JOIN loans l ON l.tenant_id = a.tenant_id AND l.loan_application_id = a.id AND l.status = 'pending_disbursement' WHERE a.tenant_id = g.tenant_id AND a.group_loan_id = g.id)))", [$t, $group['id'], $but]) as $g) { $stop[] = 'Group loan ' . $g['reference'] . ' is ' . ($g['status'] === 'in_review' ? 'still waiting for a decision.' : 'approved but not paid out to everyone yet.'); }
    return $stop;
}
/** How groups are doing, by group: people, loan rounds, loans, lent, repaid, owed, late, how many people are late, and instalments paid on time. Loans the group took in its own name count too. */
function group_figures(int $t, array $ids, string $today): array
{
    $ids = array_values(array_unique(array_map('intval', $ids))); if ($ids === []) { return []; } $in = implode(',', $ids); $out = array_fill_keys($ids, ['people' => 0, 'rounds' => 0, 'loans' => 0, 'lent' => '0', 'repaid' => '0', 'owed' => '0', 'late' => '0', 'late_people' => 0, 'days' => 0, 'due' => 0, 'timely' => 0]);
    foreach (q("SELECT customer_id, COUNT(*) AS n FROM customer_members WHERE tenant_id = ? AND customer_id IN ($in) AND left_on IS NULL GROUP BY customer_id", [$t]) as $r) { $out[(int) $r['customer_id']]['people'] = (int) $r['n']; }
    $from = "FROM loans l LEFT JOIN loan_applications a ON a.tenant_id = l.tenant_id AND a.id = l.loan_application_id LEFT JOIN group_loans g ON g.tenant_id = a.tenant_id AND g.id = a.group_loan_id WHERE l.tenant_id = ? AND COALESCE(g.customer_id, l.customer_id) IN ($in) AND l.disbursed_on IS NOT NULL";
    foreach (q("SELECT COALESCE(g.customer_id, l.customer_id) AS gid, COUNT(DISTINCT COALESCE(CONCAT('g', g.id), CONCAT('l', l.id))) AS rounds, COUNT(*) AS loans, SUM(l.principal_amount) AS lent, SUM((SELECT COALESCE(SUM(r.amount),0) FROM loan_repayments r WHERE r.tenant_id = l.tenant_id AND r.loan_id = l.id AND r.status = 'posted' AND r.reversal_of_id IS NULL)) AS repaid, SUM(IF(l.status IN ('active','in_arrears'), l.principal_outstanding + l.interest_outstanding + l.fees_outstanding + l.penalty_outstanding, 0)) AS owed, SUM(IF(l.status IN ('active','in_arrears'), l.arrears_amount, 0)) AS late, COUNT(DISTINCT IF(l.status IN ('active','in_arrears') AND l.days_overdue > 0, l.customer_id, NULL)) AS late_people, MAX(IF(l.status IN ('active','in_arrears'), l.days_overdue, 0)) AS days $from GROUP BY gid", [$t]) as $r) { $out[(int) $r['gid']] = array_diff_key($r, ['gid' => 1]) + $out[(int) $r['gid']]; }
    foreach (q("SELECT COALESCE(g.customer_id, l.customer_id) AS gid, COUNT(*) AS due, SUM(i.status = 'paid' AND i.paid_on <= i.due_date) AS timely FROM loan_schedule_items i JOIN loan_schedules s ON s.tenant_id = i.tenant_id AND s.id = i.loan_schedule_id AND s.is_current = 1 JOIN loans l ON l.tenant_id = s.tenant_id AND l.id = s.loan_id" . substr($from, strlen('FROM loans l')) . " AND i.instalment_no > 0 AND (i.status = 'paid' OR i.due_date < ?) GROUP BY gid", [$t, $today]) as $r) { $out[(int) $r['gid']]['due'] = (int) $r['due']; $out[(int) $r['gid']]['timely'] = (int) $r['timely']; }
    return $out;
}
/** The share of instalments paid on time, in words. */
function on_time(array $f): string { return (int) $f['due'] === 0 ? 'Nothing was due yet' : round($f['timely'] / $f['due'] * 100) . '% (' . number_format((int) $f['timely']) . ' of ' . number_format((int) $f['due']) . ')'; }
/** The groups a customer belongs to: [id => name]. */
function groups_of(int $t, int $customer): array { return array_column(q("SELECT c.id, c.display_name FROM customer_members m JOIN customers c ON c.tenant_id = m.tenant_id AND c.id = m.customer_id AND c.customer_type = 'group' WHERE m.tenant_id = ? AND m.member_customer_id = ? AND m.left_on IS NULL ORDER BY c.display_name", [$t, $customer])->fetchAll(), 'display_name', 'id'); }
/** Where a group loan stands: [words, badge state]. */
function group_loan_state(array $g): array
{
    if ($g['status'] !== 'approved') { return ['in_review' => ['Waiting for a decision', 'pending'], 'returned' => ['Sent back to be corrected', 'pending'], 'rejected' => ['Refused', 'rejected'], 'withdrawn' => ['Withdrawn', 'closed']][$g['status']]; } $n = (int) $g['n_wait']; $live = (int) $g['n_live'];
    return $n > 0 ? [$live > 0 || (int) $g['n_done'] > 0 ? $n . ' not paid out yet' : 'Approved, to be paid out', 'approved'] : ($live > 0 ? [(int) $g['days'] > 0 ? 'Late' : 'Being repaid', (int) $g['days'] > 0 ? 'overdue' : 'active'] : ['Finished', 'closed']);
}
/** The loan rounds of a group, newest first, with how far each one is. */
function group_rounds(int $t, int $group, int $id = 0): array
{
    return q("SELECT g.*, p.name AS product, u.full_name AS maker, v.full_name AS decider, (SELECT COUNT(*) FROM loan_applications a WHERE a.tenant_id = g.tenant_id AND a.group_loan_id = g.id) AS people, COALESCE(z.n_wait,0) AS n_wait, COALESCE(z.n_live,0) AS n_live, COALESCE(z.n_done,0) AS n_done, COALESCE(z.days,0) AS days, COALESCE(z.owed,0) AS owed, COALESCE(z.lent,0) AS lent, COALESCE(z.repaid,0) AS repaid
        FROM group_loans g JOIN loan_products p ON p.tenant_id = g.tenant_id AND p.id = g.loan_product_id LEFT JOIN users u ON u.tenant_id = g.tenant_id AND u.id = g.created_by LEFT JOIN users v ON v.tenant_id = g.tenant_id AND v.id = g.decided_by
        LEFT JOIN (SELECT a.group_loan_id, SUM(l.status = 'pending_disbursement') AS n_wait, SUM(l.status IN ('active','in_arrears')) AS n_live, SUM(l.status IN ('closed','written_off')) AS n_done, MAX(IF(l.status IN ('active','in_arrears'), l.days_overdue, 0)) AS days, SUM(IF(l.status IN ('active','in_arrears'), l.principal_outstanding + l.interest_outstanding + l.fees_outstanding + l.penalty_outstanding, 0)) AS owed, SUM(IF(l.disbursed_on IS NOT NULL, l.principal_amount, 0)) AS lent,
            SUM((SELECT COALESCE(SUM(r.amount),0) FROM loan_repayments r WHERE r.tenant_id = l.tenant_id AND r.loan_id = l.id AND r.status = 'posted' AND r.reversal_of_id IS NULL)) AS repaid FROM loan_applications a JOIN loans l ON l.tenant_id = a.tenant_id AND l.loan_application_id = a.id WHERE a.tenant_id = ? AND a.group_loan_id IS NOT NULL GROUP BY a.group_loan_id) z ON z.group_loan_id = g.id
        WHERE g.tenant_id = ? AND g.customer_id = ?" . ($id > 0 ? ' AND g.id = ?' : '') . ' ORDER BY g.id DESC', [$t, $t, $group, ...($id > 0 ? [$id] : [])])->fetchAll();
}
/** Where a group loan stands, as a coloured label. */
function group_loan_tag(array $g): string { [$words, $state] = group_loan_state($g); return '<span class="k-status ' . (['approved' => 'is-warn', 'pending' => 'is-warn', 'overdue' => 'is-bad', 'rejected' => 'is-bad', 'active' => 'is-good'][$state] ?? '') . '">' . e($words) . '</span>'; }
/** Why a member cannot leave the group now, or null. */
function member_stop(int $t, int $group, int $member, string $today, string $currency): ?string
{
    $l = one("SELECT g.reference, g.id FROM loan_applications a JOIN group_loans g ON g.tenant_id = a.tenant_id AND g.id = a.group_loan_id AND g.customer_id = ? LEFT JOIN loans l ON l.tenant_id = a.tenant_id AND l.loan_application_id = a.id WHERE a.tenant_id = ? AND a.customer_id = ? AND (a.status IN ('submitted','in_review') OR l.status = 'pending_disbursement') LIMIT 1", [$group, $t, $member]); if ($l !== null) { return 'This member is part of group loan ' . $l['reference'] . ', which is still being processed.'; }
    $mine = array_filter(still_owing($t, [$member], $today)[$member] ?? [], static fn($x) => $x['group_loan_id'] !== null && one('SELECT id FROM group_loans WHERE tenant_id = ? AND id = ? AND customer_id = ?', [$t, $x['group_loan_id'], $group]) !== null);
    return $mine === [] ? null : 'This member still owes ' . money(owing_total($mine), $currency) . ' on the loan taken with this group. It must be paid first.';
}
const GROUP_ROLES = ['' => 'Member', 'Leader' => 'Leader', 'Secretary' => 'Secretary', 'Treasurer' => 'Treasurer'];

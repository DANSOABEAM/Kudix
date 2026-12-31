
// A customer or group has one loan at a time, whatever is in the guaranteed fund. It must be fully repaid before the next is processed.
const LOANS_AT_ONCE = 1;
/**
 * What takes up a place, by customer id: loans that are not fully repaid, also when written off, and applications sent for approval.
 * A draft takes no place. $but is an application that is left out, with its loan: the one being worked on.
 */
function loan_places(int $t, array $ids, int $but = 0): array
{
    $ids = array_values(array_unique(array_map('intval', $ids))); if ($ids === []) { return []; } $in = implode(',', $ids); $out = [];
    $rows = q("SELECT l.customer_id, l.loan_number AS name FROM loans l WHERE l.tenant_id = ? AND l.customer_id IN ($in) AND NOT (l.loan_application_id <=> ?) AND (l.status IN ('pending_disbursement','active','in_arrears') OR (l.status = 'written_off'
            AND (SELECT COALESCE(SUM(w.amount), 0) FROM loan_write_offs w WHERE w.tenant_id = l.tenant_id AND w.loan_id = l.id AND w.status = 'posted') > (SELECT COALESCE(SUM(r.amount), 0) FROM loan_repayments r WHERE r.tenant_id = l.tenant_id AND r.loan_id = l.id AND r.repayment_type = 'recovery' AND r.status = 'posted' AND r.reversal_of_id IS NULL)))
        UNION ALL SELECT a.customer_id, CONCAT('application ', a.application_number) FROM loan_applications a WHERE a.tenant_id = ? AND a.customer_id IN ($in) AND a.id <> ? AND a.status IN ('submitted','in_review','approved') AND NOT EXISTS (SELECT 1 FROM loans l WHERE l.tenant_id = a.tenant_id AND l.loan_application_id = a.id)", [$t, $but, $t, $but]);
    foreach ($rows as $r) { $out[(int) $r['customer_id']][] = $r['name']; } return $out;
}
/** Says why there is no place for another loan. */
function loan_limit_text(array $has): string { $one = count($has) === 1; return 'This customer already has ' . ($one ? (str_starts_with($has[0], 'application') ? 'an ' : 'loan ') . $has[0] : count($has) . ' loans: ' . implode(', ', $has)) . '. ' . ($one ? (str_starts_with($has[0], 'application') ? 'It must be finished or withdrawn' : 'It must be fully repaid') : 'All of them must be fully repaid') . ' before another loan can be processed.'; }
/** Stops a second loan. Call inside attempt(): the customer is locked, so two people cannot take the place at once. */
function need_loan_place(int $t, int $customer, int $but = 0): void
{
    q('SELECT id FROM customers WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $customer]); $has = loan_places($t, [$customer], $but)[$customer] ?? []; need(count($has) < LOANS_AT_ONCE, loan_limit_text($has));
}

// Whether a customer has enough in the guaranteed fund for a loan. Shown in red or green wherever a customer is found.
// The loan pages check the exact amount again before they save or submit anything.

/** Loan products that can be used now, with the branches they are kept to. */
function loan_offers(int $t): array
{
    $only = []; foreach (q('SELECT loan_product_id, branch_id FROM product_branches WHERE tenant_id = ? AND loan_product_id IS NOT NULL', [$t]) as $r) { $only[(int) $r['loan_product_id']][] = (int) $r['branch_id']; }
    return array_map(static fn($p) => $p + ['only' => $only[(int) $p['id']] ?? []], array_column(q('SELECT p.* FROM loan_products p WHERE p.tenant_id = ? AND p.is_active = 1 AND EXISTS (SELECT 1 FROM loan_product_stages s WHERE s.tenant_id = p.tenant_id AND s.loan_product_id = p.id) ORDER BY p.name', [$t])->fetchAll(), null, 'id'));
}
/** The products for this kind of customer in this branch. */
function offers_for(array $offers, string $type, int $branch): array { $kind = in_array($type, ['joint', 'group'], true) ? 'group' : $type; return array_filter($offers, static fn($p) => ($p['loan_type'] === 'other' || $p['loan_type'] === $kind) && ($p['only'] === [] || in_array($branch, $p['only'], true))); }
/**
 * What the guaranteed fund of each customer can carry, by customer id. 'state' is one of:
 *   good  the free guaranteed fund covers a loan, up to 'most'
 *   held  the guaranteed fund is enough for the loan the customer has, but not for another one
 *   low   the guaranteed fund is below the percentage: no loan
 *   group a group: every member keeps a guaranteed fund of their own
 *   full  the customer has as many loans as anyone may have at once: no loan, whatever is in the guaranteed fund
 * 'least' is the product with the smallest loan, 'needed' is what the loans in progress need.
 */
function gf_checks(int $t, array $ids): array
{
    $ids = array_values(array_unique(array_map('intval', $ids))); if ($ids === []) { return []; } $offers = loan_offers($t); $out = [];
    $rows = q("SELECT c.id, c.customer_type, c.branch_id, a.account_number, a.status, COALESCE(a.ledger_balance, 0) AS balance, IF(a.status = 'active', GREATEST(a.ledger_balance - a.hold_amount, 0), 0) AS free,
        (SELECT COALESCE(SUM(x.gf_required), 0) FROM loan_applications x LEFT JOIN loans l ON l.tenant_id = x.tenant_id AND l.loan_application_id = x.id WHERE x.tenant_id = c.tenant_id AND x.customer_id = c.id AND (x.status IN ('submitted','in_review','approved') OR l.status IN ('pending_disbursement','active','in_arrears'))) AS needed
        FROM customers c LEFT JOIN savings_accounts a ON a.tenant_id = c.tenant_id AND a.customer_id = c.id AND a.savings_product_id IN (SELECT p.id FROM savings_products p WHERE p.tenant_id = c.tenant_id AND p.is_guarantee_fund = 1)
        WHERE c.tenant_id = ? AND c.id IN (" . implode(',', array_fill(0, count($ids), '?')) . ") ORDER BY a.status = 'closed' DESC, a.id DESC", [$t, ...$ids])->fetchAll();
    $has = loan_places($t, $ids);
    foreach ($rows as $r) {
        $most = $least = $share = null;
        foreach (offers_for($offers, $r['customer_type'], (int) $r['branch_id']) as $p) {
            if ($p['gf_percent'] === null) { continue; } if ($share === null || bccomp($p['gf_percent'], $share, 6) < 0) { $share = (string) $p['gf_percent']; } if ($least === null || bccomp($p['min_amount'], $least['min_amount'], 4) < 0) { $least = $p; }
            $can = bccomp($p['gf_percent'], '0', 6) === 0 ? $p['max_amount'] : bcdiv(bcmul($r['free'], '100', 6), $p['gf_percent'], 2); if (bccomp($can, $p['max_amount'], 4) > 0) { $can = $p['max_amount']; }
            if (bccomp($can, $p['min_amount'], 4) >= 0 && ($most === null || bccomp($can, $most, 4) > 0)) { $most = $can; }
        }
        $covered = bccomp($r['needed'], '0', 4) > 0 && bccomp($r['balance'], $r['needed'], 4) >= 0; $places = $has[(int) $r['id']] ?? []; $state = $r['customer_type'] === 'group' && gf_only() && bccomp($r['needed'], '0', 4) === 0 ? 'group' : (count($places) >= LOANS_AT_ONCE ? 'full' : ($most !== null ? 'good' : ($covered ? 'held' : 'low'))); $share = $share === null ? null : rtrim(rtrim(bcadd($share, '0', 2), '0'), '.') . '%';
        $out[(int) $r['id']] = ['state' => $state, 'balance' => $r['balance'], 'free' => $r['free'], 'needed' => $r['needed'], 'covered' => $covered, 'places' => $places, 'most' => $most, 'least' => $least, 'share' => $share, 'account' => $r['status'] === 'active' ? $r['account_number'] : null,
            'says' => match (true) { $state === 'group' => 'Each member has their own', $state === 'full' => (str_starts_with($places[0], 'application') ? 'Has an application' : 'Has a loan') . ', no new one', $state === 'good' => 'Loan up to ' . money($most), $state === 'held' => 'Held for a loan', $r['account_number'] === null => 'No guaranteed fund account', $share === null => 'No loan product ready', default => "Below $share, no loan" }];
    }
    return $out;
}
function gf_colour(array $g): string { return $g['state'] === 'low' || ($g['state'] === 'full' && !$g['covered']) ? 'k-bad' : 'k-good'; }
/** The guaranteed fund balance in red or green, with what it means. */
function gf_cell(?array $g): string { return $g === null ? '-' : '<span class="k-gf ' . gf_colour($g) . '"><strong>' . e(money($g['balance'])) . '</strong><small>' . e($g['says']) . '</small></span>'; }
/** For pick_customer(): the guaranteed fund beside each customer. $strict is for a page that may be used only with enough guaranteed fund. */
function gf_column(int $t, bool $strict = false): callable
{
    return static function (array $rows) use ($t, $strict): array { $pay = can('savings_transactions.deposit'); return ['Guaranteed fund balance', array_map(static fn($g) => [gf_cell($g), !$strict || in_array($g['state'], ['good', 'group'], true) ? null : ($g['state'] !== 'full' && $pay && $g['account'] !== null ? '<a class="btn btn-sm btn-outline-danger" href="take_deposit.php?number=' . e($g['account']) . '">Take guaranteed fund deposit</a>' : '<span class="k-bad">No loan yet</span>')], gf_checks($t, array_column($rows, 'id')))]; };
}
/** Says why there is no loan. */
function gf_refusal(array $g, string $currency): string
{
    if ($g['state'] === 'full') { return loan_limit_text($g['places']); } if ($g['account'] === null) { return 'No loan can be processed. This customer has no guaranteed fund account that can be used.'; } if ($g['share'] === null) { return 'No loan can be processed. No loan product with a guaranteed fund percentage fits this customer.'; }
    return $g['state'] === 'held' ? 'No new loan can be processed. The guaranteed fund of ' . money($g['balance'], $currency) . ' is held for the loan this customer already has. Another loan needs its own ' . $g['share'] . '.' : 'No loan can be processed. The free guaranteed fund is ' . money($g['free'], $currency) . ', below ' . $g['share'] . ' of even the smallest loan.';
}

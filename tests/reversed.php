<?php
// Opens every page and Excel list that somebody can reach and looks for entries that were reversed. Used by other tests; not part of the application.
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
/** Checks that no page shows a reversed entry or its correction. The audit log, notices and requests tell of reversals on purpose. */
function reversed_nowhere(array $people, int $tenant, int $most = 220): void
{
    $refs = [];
    foreach (['journal_entries', 'cash_transfers', 'cash_transactions', 'savings_transactions', 'collector_remittances', 'susu_collections', 'susu_payouts', 'loan_disbursements', 'loan_repayments', 'loan_fee_payments', 'expenses', 'other_income', 'fixed_deposit_events'] as $table) {
        $s = $GLOBALS["db"]->prepare("SELECT * FROM $table x WHERE x.tenant_id = ? AND (x.reversal_of_id IS NOT NULL OR EXISTS (SELECT 1 FROM $table y WHERE y.tenant_id = x.tenant_id AND y.reversal_of_id = x.id))"); $s->execute([$tenant]); foreach ($s->fetchAll() as $r) { foreach (['reference', 'transfer_group'] as $k) { if (($r[$k] ?? '') !== '') { $refs[(string) $r[$k]] = $table; } } }
    }
    $s = $GLOBALS['db']->prepare('SELECT source_reference, taken_reference FROM fund_transfers WHERE tenant_id = ?'); $s->execute([$tenant]); foreach ($s->fetchAll() as $r) { unset($refs[$r['source_reference']], $refs[$r['taken_reference']]); } // a transfer of a wrong entry is no reversal: it says on purpose which receipt it moved
    check('There are reversed entries to look for', $refs !== []); if ($refs === []) { return; }
    $skip = ['audit_logs.php', 'notifications.php', 'approvals.php', 'logout.php', 'login.php', 'assistant.php', 'pulse.php', 'transfer.php']; $find = '/(?<![A-Z0-9-])(' . implode('|', array_map(static fn($x) => preg_quote((string) $x, '/'), array_keys($refs))) . ')(?![0-9-])/';
    foreach ($people as $who => $w) {
        $todo = ['dashboard.php', 'reports.php', 'savings_transactions.php', 'ledger.php', 'journals.php', 'cash_book.php', 'call_over.php', 'disbursements.php', 'take_deposit.php']; $seen = []; $kinds = []; $bad = []; $files = 0;
        while ($todo !== [] && count($seen) < $most) {
            $p = array_shift($todo); if (isset($seen[$p])) { continue; } $seen[$p] = true; $w->get("/tenant/$p"); if ($w->status !== 200) { continue; } $page = html_entity_decode($w->body);
            if (preg_match($find, $page, $x)) { $bad[] = "$p shows $x[1]"; }
            preg_match_all('/href="(?:\/tenant\/)?([a-z_]+\.php(?:\?[^"#]*)?)/', $page, $m); foreach ($m[1] as $l) { $f = strtok($l, '?'); $kind = $f . '?' . preg_replace('/=[^&]*/', '', (string) parse_url($l, PHP_URL_QUERY)); if (!in_array($f, $skip, true) && !str_contains($l, 'file') && ($kinds[$kind] = ($kinds[$kind] ?? 0) + 1) <= 12) { $todo[] = $l; } }
            if (preg_match('~<form(?:(?!</form>).)*class="k-xls"(?:(?!</form>).)*</form>~s', $w->body, $m) === 1 && $files < 40) { $files++; $d = []; preg_match_all('/<input type="hidden" name="([^"]+)" value="([^"]*)"/', $m[0], $h, PREG_SET_ORDER); foreach ($h as $x) { $d[$x[1]] = html_entity_decode($x[2]); } $to = preg_match('/action="([^"]+)"/', $m[0], $x) ? html_entity_decode($x[1]) : $p; if ($to[0] === '?') { $to = strtok($p, '?') . $to; } $w->raw("/tenant/$to", $d); if (!$w->isExcel()) { $bad[] = "$p gives no Excel file ($w->status)"; } elseif (preg_match($find, $w->sheet(), $x)) { $bad[] = "Excel of $p shows $x[1]"; } }
        }
        check('No page of ' . $who . ' shows a reversed entry (' . count($seen) . ' pages, ' . $files . ' files)', $bad === [], implode('; ', array_slice($bad, 0, 12)));
    }
}

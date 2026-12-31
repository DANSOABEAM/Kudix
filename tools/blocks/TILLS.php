// The tills of the officers. With the three roles, only the General Manager or the accountant opens and closes a till; the officer works with it.

/** Every till that the signed-in person may open: its officer, the cash in it and whether it is open now. */
function tills_now(int $t): array
{
    $s = $GLOBALS['kudixAccount']['permissions']['teller_sessions.approve'] ?? 'own'; if ($s === 'own') { return []; } [$w, $p] = branch_filter($s, 'l.branch_id');
    return q("SELECT l.id, l.user_id, l.deposit_limit, l.withdrawal_limit, c.name AS till, c.balance, u.full_name, b.name AS branch, b.status AS branch_status, s.status, s.opened_at, s.business_date, o.full_name AS opener, (SELECT GROUP_CONCAT(a.name ORDER BY a.name SEPARATOR ', ') FROM areas a WHERE a.tenant_id = l.tenant_id AND a.cashier_user_id = l.user_id AND a.is_active = 1) AS areas FROM tellers l JOIN cash_accounts c ON c.tenant_id = l.tenant_id AND c.id = l.cash_account_id AND c.is_active = 1 JOIN users u ON u.tenant_id = l.tenant_id AND u.id = l.user_id AND u.status = 'active' JOIN branches b ON b.tenant_id = l.tenant_id AND b.id = l.branch_id LEFT JOIN teller_sessions s ON s.tenant_id = l.tenant_id AND s.teller_id = l.id AND s.status <> 'closed' LEFT JOIN users o ON o.tenant_id = s.tenant_id AND o.id = s.opened_by WHERE l.tenant_id = ? AND l.status = 'active' AND $w ORDER BY b.is_head_office DESC, b.name, u.full_name, l.id", [$t, ...$p])->fetchAll();
}
/** Whether a till has the limits it needs. With the three roles any amount may be received, and a payout limit of zero means that nothing is paid out of the till. */
function till_limits_set(array $l): bool { return gf_only() || (bccomp($l['deposit_limit'], '0', 4) > 0 && bccomp($l['withdrawal_limit'], '0', 4) > 0); }
/** Why a closed till cannot be opened, or nothing. */
function till_blocked(array $l): string { return $l['branch_status'] !== 'active' ? 'The branch is closed' : (till_limits_set($l) ? '' : 'Set its limits first'); }
/** Opens one till for its officer, with the cash that is in it. $seen is the amount that stood on the screen. */
function open_till(int $t, array $day, int $teller, string $seen): void
{
    $me = $GLOBALS['kudixAccount']; $s = $me['permissions']['teller_sessions.approve'] ?? 'own'; $l = one("SELECT l.*, u.full_name FROM tellers l JOIN users u ON u.tenant_id = l.tenant_id AND u.id = l.user_id AND u.status = 'active' WHERE l.tenant_id = ? AND l.id = ? AND l.status = 'active'", [$t, $teller]);
    need($l !== null && ($s === 'tenant' || ($s === 'branch' && in_array((int) $l['branch_id'], my_branches(), true))), 'That till was not found.'); $cash = lock_cash($t, (int) $l['cash_account_id']); need_open_branch($t, (int) $l['branch_id']);
    need(till_limits_set($l), 'Set the deposit and withdrawal limits of ' . $cash['name'] . ' first.');
    $stop = till_stopped($t, (int) $cash['id'], $day['business_date']); need($stop === null, $cash['name'] . ': ' . lcfirst((string) $stop));
    need(one("SELECT id FROM teller_sessions WHERE tenant_id = ? AND teller_id = ? AND status IN ('open','pending_close')", [$t, $l['id']]) === null, $cash['name'] . ' is already open.'); need($seen === $cash['balance'], 'The cash in ' . $cash['name'] . ' is now ' . money($cash['balance'], $day['currency']) . '. Check it and open the till again.');
    q("INSERT INTO teller_sessions (tenant_id, branch_id, teller_id, session_number, business_date, opening_balance, opened_at, opened_by) VALUES (?,?,?,?,?,?, UTC_TIMESTAMP(), ?)", [$t, $l['branch_id'], $l['id'], tenant_number($t, 'session', 'TS-'), $day['business_date'], $cash['balance'], $me['id']]);
    audit('till.opened', 'success', ['branch_id' => $l['branch_id'], 'target_type' => 'teller_session', 'target_id' => (int) $GLOBALS['db']->lastInsertId(), 'after' => ['opening' => $cash['balance'], 'date' => $day['business_date'], 'cashier' => $l['full_name']]]);
    if ((int) $l['user_id'] !== (int) $me['id']) { notify_user($t, (int) $l['user_id'], 'Your till is open', $me['full_name'] . ' opened your till for ' . show_date($day['business_date']) . ' with ' . money($cash['balance'], $day['currency']) . ' in it. You can take money now.', 'take_deposit.php'); }
}
/** The tills side by side, each with its button. The forms are handled by cash.php; $back is the page to return to. */
function tills_panel(int $t, string $currency, string $date, string $zone, string $back = ''): void
{
    $me = $GLOBALS['kudixAccount']; $all = tills_now($t); if ($all === []) { return; } $early = $date > (new DateTimeImmutable('now', new DateTimeZone($zone)))->format('Y-m-d'); $may = $me['tenant_status'] !== 'read_only' && in_array('savings', $me['modules'], true);
    $row = static fn(string $k, string $v): string => '<input type="hidden" name="' . $k . '" value="' . e($v) . '">'; $to = $row('back', $back); $shut = array_values(array_filter($all, static fn($l) => $l['status'] === null && till_blocked($l) === '')); $n = count(array_filter($all, static fn($l) => $l['status'] !== null)); $held = '0'; $seen = []; foreach ($shut as $l) { $held = bcadd($held, $l['balance'], 4); $seen[] = $l['id'] . ':' . $l['balance']; }
    $form = static fn(string $do, string $body, string $button, string $ask, string $class): string => str_replace('method="post"', 'method="post" action="cash.php"', post_form($do, $body . $to, $button, $ask, $class));
    echo '<section class="k-panel" id="tills" data-live="tills"><div class="k-panel-head"><h2>Tills <small class="k-count-of">' . $n . ' of ' . count($all) . ' open</small></h2>' . ($may && count($shut) > 1 ? $form('open_tills', $row('seen', implode(',', $seen)), 'Open all tills', 'Open ' . count($shut) . ' tills for ' . show_date($date) . '? Together they hold ' . money($held, $currency) . '.', 'btn-sm btn-primary') : '') . '</div>';
    if ($early) { echo '<p class="k-quiet mb-2">The business date is ' . e(show_date($date)) . ', ahead of today. Everything the officers enter gets that date.</p>'; } echo '<ul class="k-tills">';
    foreach ($all as $l) {
        $why = till_blocked($l); $on = $l['status'] !== null; $old = $on && $l['business_date'] !== $date;
        echo '<li class="' . ($on ? 'is-open' : '') . '"><span class="k-face is-f' . crc32($l['full_name']) % 5 . '" aria-hidden="true">' . e(initials($l['full_name'])) . '</span><span class="k-who-text"><strong>' . e($l['full_name']) . '</strong><small class="k-one-line" title="' . e($l['areas'] ?? '') . '">' . e($l['areas'] ?? $l['branch']) . '</small><small>' . e(money($l['balance'], $currency)) . ' in the till</small></span>'
            . ($on ? '<span class="k-status is-' . ($l['status'] === 'open' && !$old ? 'good' : 'warn') . '" title="' . e('Opened by ' . ($l['opener'] ?? 'the officer') . ' at ' . local_time($l['opened_at'], 'H:i')) . '">' . e($l['status'] !== 'open' ? 'Being counted' : ($old ? 'Open since ' . show_date($l['business_date']) : 'Open')) . '</span>' : ($why !== '' ? '<span class="k-quiet">' . e($why) . '</span>' : ($may ? $form('open_till', $row('row', (string) $l['id']) . $row('seen', $l['balance']), 'Open till', 'Open the till of ' . $l['full_name'] . ' with ' . money($l['balance'], $currency) . ' in it' . ($early ? ', for ' . show_date($date) : '') . '?', 'btn-sm btn-primary') : '<span class="k-status">Closed</span>'))) . '</li>';
    }
    echo '</ul></section>';
}

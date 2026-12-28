// Read-only audit log with filters and a permission-controlled CSV export.

$me = require_login();
$prefix = KUDIX_IS_TENANT ? 'audit' : 'platform_audit';
$scope = require_permission("$prefix.view");
// Platform staff see platform events only. Tenant events stay with the tenant.
$where = KUDIX_IS_TENANT ? ['tenant_id = ?'] : ['tenant_id IS NULL']; $params = KUDIX_IS_TENANT ? [$me['tenant_id']] : [];
if ($scope === 'own') { $where[] = "actor_type = 'tenant_user' AND actor_id = ?"; $params[] = $me['id']; }
if ($scope === 'branch') { $ids = $me['branch_ids'] ?: [0]; $where[] = 'branch_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')'; array_push($params, ...array_map('intval', $ids)); }

$f = ['from' => input('from', 10, $_GET), 'to' => input('to', 10, $_GET), 'action' => input('action', 100, $_GET), 'result' => input('result', 10, $_GET)];
$tz = new DateTimeZone($me['timezone']); $utc = new DateTimeZone('UTC');
foreach (['from' => '>=', 'to' => '<'] as $k => $op) {
    $d = DateTimeImmutable::createFromFormat('!Y-m-d', $f[$k], $tz);
    if ($d === false || $d->format('Y-m-d') !== $f[$k]) { $f[$k] = ''; continue; }
    $where[] = "created_at $op ?"; $params[] = ($k === 'to' ? $d->modify('+1 day') : $d)->setTimezone($utc)->format('Y-m-d H:i:s');
}
if ($f['action'] !== '') { $where[] = 'action LIKE ?'; $params[] = addcslashes($f['action'], '%_\\') . '%'; }
if (in_array($f['result'], ['success', 'denied', 'failed'], true)) { $where[] = 'result = ?'; $params[] = $f['result']; } else { $f['result'] = ''; }
$cond = implode(' AND ', $where);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check(); require_permission("$prefix.export");
    $rows = q("SELECT created_at, actor_name, action, target_type, target_id, result, reason, ip_address, request_id FROM audit_logs WHERE $cond ORDER BY id DESC LIMIT 10000", $params)->fetchAll();
    $db->beginTransaction();
    if (KUDIX_IS_TENANT) { q('INSERT INTO export_logs (tenant_id, user_id, report_code, format, filters, row_count, ip_address) VALUES (?,?,?,?,?,?,?)', [$me['tenant_id'], $me['id'], 'audit_logs', 'csv', json_encode($f), count($rows), client_ip()]); }
    audit('audit.exported', 'success', ['after' => ['filters' => $f, 'rows' => count($rows)]]);
    $db->commit();
    while (ob_get_level() > 0) { ob_end_clean(); }
    header('Content-Type: text/csv; charset=UTF-8'); header('Content-Disposition: attachment; filename="audit-log-' . gmdate('Ymd-His') . '.csv"');
    $out = fopen('php://output', 'w'); fwrite($out, "\xEF\xBB\xBF");
    // A leading quote stops spreadsheet programs running a cell as a formula.
    $cell = static fn($v) => preg_match('/^[=+\-@\t\r]/', (string) $v) ? "'" . $v : (string) $v;
    $line = static fn(array $r) => fputcsv($out, array_map($cell, $r), ',', '"', '');
    $line([KUDIX_IS_TENANT ? $me['tenant_name'] : 'KUDIX platform', 'Audit log', 'Generated ' . local_time(gmdate('Y-m-d H:i:s')) . ' ' . $me['timezone']]);
    $line(['Filters', 'From: ' . ($f['from'] ?: 'any'), 'To: ' . ($f['to'] ?: 'any'), 'Action: ' . ($f['action'] ?: 'any'), 'Result: ' . ($f['result'] ?: 'any')]);
    $line(['Time', 'Person', 'Action', 'Target', 'Target ID', 'Result', 'Reason', 'Address', 'Reference']);
    foreach ($rows as $r) { $r['created_at'] = local_time($r['created_at'], 'Y-m-d H:i:s'); $line(array_values($r)); }
    fclose($out); exit;
}

$per = 50; $total = (int) q("SELECT COUNT(*) FROM audit_logs WHERE $cond", $params)->fetchColumn();
$pages = max(1, (int) ceil($total / $per)); $page = min($pages, max(1, (int) input('page', 8, $_GET)));
$rows = q("SELECT created_at, actor_type, actor_name, action, target_type, target_id, result, ip_address, request_id FROM audit_logs WHERE $cond ORDER BY id DESC LIMIT $per OFFSET " . ($page - 1) * $per, $params)->fetchAll();
$query = static fn(array $x = []) => e('audit_logs.php?' . http_build_query(array_filter($x + $f, static fn($v) => $v !== '')));
page_start('Audit log', 'A permanent record of sign-ins and changes. Entries cannot be edited.');
?>
<form class="k-panel k-filters" method="get">
  <div><label class="form-label" for="from">From</label><input class="form-control" type="date" id="from" name="from" value="<?= e($f['from']) ?>"></div>
  <div><label class="form-label" for="to">To</label><input class="form-control" type="date" id="to" name="to" value="<?= e($f['to']) ?>"></div>
  <div><label class="form-label" for="action">Action starts with</label><input class="form-control" id="action" name="action" value="<?= e($f['action']) ?>" placeholder="login"></div>
  <div><label class="form-label" for="result">Result</label><select class="form-select" id="result" name="result"><option value="">Any</option><?php foreach (['success' => 'Success', 'denied' => 'Denied', 'failed' => 'Failed'] as $k => $v): ?><option value="<?= $k ?>"<?= $f['result'] === $k ? ' selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select></div>
  <button class="btn btn-primary">Apply</button><a class="btn btn-link" href="audit_logs.php">Clear</a>
</form>
<section class="k-panel" data-live="list"><div class="k-panel-head"><h2><?= number_format($total) ?> <?= $total === 1 ? 'entry' : 'entries' ?></h2><?php if ($total > 0 && can("$prefix.export")): ?><form method="post" action="<?= $query() ?>"><?= csrf_field() ?><button class="btn btn-sm btn-outline-secondary"><i class="fa-solid fa-file-csv" aria-hidden="true"></i> Export CSV</button></form><?php endif; ?></div>
<?php if ($rows === []): ?><p class="k-empty">No entries match these filters. Clear them to see everything.</p><?php else: ?>
<div class="table-responsive"><table class="table"><thead><tr><th>Time</th><th>Person</th><th>Action</th><th>Target</th><th>Result</th><th>Address</th></tr></thead><tbody>
<?php foreach ($rows as $r): ?><tr><td class="text-nowrap"><?= e(local_time($r['created_at'], date_style() . ', H:i:s')) ?></td><td><?= e($r['actor_name'] ?? ucfirst($r['actor_type'])) ?></td><td><?= e($r['action']) ?></td><td><?= e(trim(($r['target_type'] ?? '') . ' ' . ($r['target_id'] ?? ''))) ?></td><td><span class="k-status <?= $r['result'] === 'success' ? 'is-good' : 'is-bad' ?>"><?= e(ucfirst($r['result'])) ?></span></td><td><?= e($r['ip_address']) ?></td></tr><?php endforeach; ?>
</tbody></table></div>
<nav class="k-pages" aria-label="Pages"><?php if ($page > 1): ?><a class="btn btn-sm btn-outline-secondary" href="<?= $query(['page' => $page - 1]) ?>">Newer</a><?php endif; ?><span>Page <?= $page ?> of <?= $pages ?></span><?php if ($page < $pages): ?><a class="btn btn-sm btn-outline-secondary" href="<?= $query(['page' => $page + 1]) ?>">Older</a><?php endif; ?></nav>
<?php endif; ?></section>
<?php
page_end();

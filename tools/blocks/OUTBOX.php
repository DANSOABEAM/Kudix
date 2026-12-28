// Sends waiting SMS and email. Used by the messages job, and by the button under SMS settings.

/** Sends what is waiting, for one institution or for all. Stops after $seconds. Returns [sent, not sent, true when another run is busy]. */
function send_waiting(?int $only, int $seconds, int $most = 500): array
{
    if ((int) q("SELECT GET_LOCK(CONCAT('kudix_messages_', MD5(DATABASE())), 0)")->fetchColumn() !== 1) { return [0, 0, true]; }
    $began = time(); $done = $failed = 0; $routes = []; [$w, $p] = $only === null ? ['tenant_id > 0', []] : ['tenant_id = ?', [$only]];
    try {
        // A message whose sending was interrupted may have arrived, so it is never sent again by itself.
        q("UPDATE message_logs SET status = 'failed', provider_response = 'Sending was interrupted. It may have arrived.' WHERE $w AND status = 'sending' AND updated_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 10 MINUTE)", $p);
        q("UPDATE message_logs SET status = 'failed', provider_response = COALESCE(provider_response, 'It waited for more than a day.') WHERE $w AND status = 'queued' AND created_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 24 HOUR)", $p);
        $list = q("SELECT m.id, m.tenant_id FROM message_logs m JOIN tenants t ON t.id = m.tenant_id AND t.status IN ('trial','active','grace') WHERE m.$w AND m.status = 'queued' AND m.next_attempt_at <= UTC_TIMESTAMP() ORDER BY m.next_attempt_at, m.id LIMIT $most", $p)->fetchAll();
        foreach ($list as $row) {
            if (time() - $began > $seconds) { break; } $t = (int) $row['tenant_id']; $id = (int) $row['id'];
            try {
                if (q("UPDATE message_logs SET status = 'sending', attempts = attempts + 1 WHERE tenant_id = ? AND id = ? AND status = 'queued'", [$t, $id])->rowCount() !== 1) { continue; } $m = one('SELECT * FROM message_logs WHERE tenant_id = ? AND id = ?', [$t, $id]);
                if ($m['customer_id'] !== null && !agreed_to($t, (int) $m['customer_id'], $m['channel'])) { q("UPDATE message_logs SET status = 'suppressed', provider_response = 'The customer no longer agrees.' WHERE tenant_id = ? AND id = ?", [$t, $id]); continue; }
                $k = $t . $m['channel']; if (!array_key_exists($k, $routes)) { $x = q("SELECT i.id FROM tenant_integrations i JOIN payment_providers p ON p.id = i.provider_id AND p.category = ? WHERE i.tenant_id = ? AND i.is_active = 1 ORDER BY i.id LIMIT 1", [$m['channel'], $t])->fetchColumn(); $routes[$k] = $x === false ? null : integration($t, (int) $x, true); } $i = $routes[$k];
                if ($i === null) { q("UPDATE message_logs SET status = 'queued', attempts = attempts - 1, next_attempt_at = DATE_ADD(UTC_TIMESTAMP(), INTERVAL 30 MINUTE), provider_response = 'No connection is switched on.' WHERE tenant_id = ? AND id = ?", [$t, $id]); continue; }
                [$ok, $number, $said, $again] = $m['channel'] === 'email' ? (static function () use ($i, $m, $t, $id): array { [$ok, $said, $again] = $i['unreadable'] ? [false, UNREADABLE, true] : smtp_send($i['set'] + $i['secret'], $m['recipient'], $m['subject'] ?? 'Message', $m['body'], "kudix-$t-$id"); return [$ok, null, $said, $again]; })() : send_sms($i, $m['recipient'], $m['body'], "$t-$id");
                if ($ok) { q("UPDATE message_logs SET status = 'sent', integration_id = ?, provider_message_id = ?, provider_response = ?, sent_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND id = ?", [$i['id'], $number === null ? null : mb_substr($number, 0, 120), mb_substr($said, 0, 500), $t, $id]); $done++; continue; }
                $try = (int) $m['attempts']; $next = $again && $try < 5; q("UPDATE message_logs SET status = ?, integration_id = ?, next_attempt_at = DATE_ADD(UTC_TIMESTAMP(), INTERVAL ? MINUTE), provider_response = ? WHERE tenant_id = ? AND id = ?", [$next ? 'queued' : 'failed', $i['id'], [1, 5, 30, 120, 360][min($try, 5) - 1], mb_substr($said, 0, 500), $t, $id]); $failed++;
            } catch (Throwable $x) { $failed++; kudix_log('error', "Tenant $t, message $id: " . get_class($x) . ': ' . $x->getMessage()); }
        }
    } finally { q("SELECT RELEASE_LOCK(CONCAT('kudix_messages_', MD5(DATABASE())))"); }
    return [$done, $failed, false];
}

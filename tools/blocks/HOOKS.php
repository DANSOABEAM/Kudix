// Receiving side for providers: finds the connection by the secret address, reads the notice and keeps a record of it.

ini_set('display_errors', '0'); header_remove('X-Powered-By'); header('Cache-Control: no-store'); header('X-Content-Type-Options: nosniff');
set_exception_handler(static function (Throwable $x): void { kudix_log('error', get_class($x) . ': ' . $x->getMessage() . ' at ' . $x->getFile() . ':' . $x->getLine()); hook_end(500, 'error'); });

/** Whether an address is in a list of addresses and ranges, such as 10.0.0.0/8. */
function address_in(string $ip, array $list): bool
{
    $a = @inet_pton($ip); if ($a === false) { return false; }
    foreach ($list as $r) {
        [$net, $bits] = explode('/', trim((string) $r), 2) + [1 => (string) (strlen($a) * 8)]; $b = @inet_pton($net); if ($b === false || strlen($b) !== strlen($a) || !ctype_digit($bits) || (int) $bits > strlen($a) * 8) { continue; }
        $whole = intdiv((int) $bits, 8); $rest = (int) $bits % 8; if (substr($a, 0, $whole) === substr($b, 0, $whole) && ($rest === 0 || (ord($a[$whole]) ^ ord($b[$whole])) >> (8 - $rest) === 0)) { return true; }
    }
    return false;
}
/** The visitor's address. What a visitor writes in a header is never believed: only a proxy named in the private configuration ("trusted_proxies") may pass an address on. */
function client_ip(): string
{
    $plain = static fn(string $x): string => preg_replace('/^::ffff:(?=\d+\.)/i', '', trim($x)); $ip = $plain((string) ($_SERVER['REMOTE_ADDR'] ?? '')) ?: '0.0.0.0'; $trust = (array) ($GLOBALS['config']['trusted_proxies'] ?? []);
    if ($trust === [] || !address_in($ip, $trust)) { return $ip; }
    foreach (array_reverse(explode(',', (string) ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? ''))) as $x) { $x = $plain($x); if (filter_var($x, FILTER_VALIDATE_IP) === false) { break; } $ip = $x; if (!address_in($x, $trust)) { break; } }
    return $ip;
}
/** Whether the visitor's connection is encrypted, here or at a trusted proxy. */
function is_https(): bool { return (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') || (strtolower((string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https' && address_in((string) ($_SERVER['REMOTE_ADDR'] ?? ''), (array) ($GLOBALS['config']['trusted_proxies'] ?? []))); }
function hook_end(int $status, string $text, string $type = 'text/plain'): never { if (!headers_sent()) { http_response_code($status); header("Content-Type: $type; charset=UTF-8"); } echo $text; exit; }
/** Finds the connection behind the address. $find looks for one that belongs to the whole platform. Returns [connection with secrets, raw body, values]. */
function hook_open(array $kinds, bool $get = false, ?callable $find = null): array
{
    if ($GLOBALS['isProduction'] && !is_https()) { hook_end(403, 'https is required'); }
    if (!in_array($_SERVER['REQUEST_METHOD'], $get ? ['POST', 'PUT', 'GET'] : ['POST', 'PUT'], true)) { header('Allow: POST'); hook_end(405, 'method not allowed'); }
    $key = trim((string) ($_SERVER['PATH_INFO'] ?? ''), '/'); if ($key === '' && is_string($_GET['k'] ?? null)) { $key = $_GET['k']; } $i = null;
    if (preg_match('/^[0-9a-f]{48}$/', $key) === 1 && ($find === null || ($i = $find($key)) === null)) { $r = one("SELECT i.id, i.tenant_id, t.status FROM tenant_integrations i JOIN tenants t ON t.id = i.tenant_id WHERE i.webhook_key_hash = ?", [hash('sha256', $key)]); if ($r !== null && !in_array($r['status'], ['pending', 'archived'], true)) { $i = integration((int) $r['tenant_id'], (int) $r['id'], true); $i['tenant_status'] = $r['status']; } }
    if ($i === null || !in_array($i['category'], $kinds, true)) { kudix_log('warning', 'Notice sent to an unknown address from ' . client_ip()); hook_end(404, 'not found'); }
    // The institution can name the addresses its provider sends from. A leaked address is then worth nothing to anyone else.
    if (($only = trim((string) ($i['set']['only_from'] ?? ''))) !== '' && !address_in(client_ip(), preg_split('~[\s,;]+~', $only))) { kudix_log('warning', 'Notice for connection ' . ($i['id'] ?? 'SMS') . ' refused from ' . client_ip()); hook_end(403, 'not allowed from this address'); }
    $body = (string) file_get_contents('php://input', false, null, 0, 262145); if (strlen($body) > 262144) { hook_end(413, 'too large'); } $v = json_decode($body, true); if (!is_array($v)) { $v = $_POST + ($get ? array_diff_key($_GET, ['k' => 1]) : []); if ($v === [] && $body !== '') { parse_str($body, $v); } } return [$i, $body, $v];
}
/** Keeps the notice. Returns its ID, or null when the same one was already received. Phone numbers are shortened and secrets left out. */
function hook_record(array $i, string $event, bool $valid, array $values): ?int
{
    global $db; $t = (int) $i['tenant_id']; if (!$valid && (int) q("SELECT COUNT(*) FROM webhook_events WHERE provider_id = ? AND integration_id = ? AND status = 'rejected' AND created_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 HOUR)", [$i['provider_id'], $i['id']])->fetchColumn() >= 100) { return null; }
    try { q('INSERT INTO webhook_events (provider_id, tenant_id, integration_id, event_key, signature_valid, payload, headers, ip_address, status, attempts, error_message) VALUES (?,?,?,?,?,?,?,?,?,1,?)', [$i['provider_id'], $t, $i['id'], substr($event, 0, 150), (int) $valid, (string) json_encode(safe_answer($values), JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR), json_encode(['type' => mb_substr((string) ($_SERVER['CONTENT_TYPE'] ?? ''), 0, 100), 'agent' => mb_substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 100)], JSON_INVALID_UTF8_SUBSTITUTE), client_ip(), $valid ? 'received' : 'rejected', $valid ? null : 'The signature is missing or wrong']); return (int) $db->lastInsertId(); }
    catch (PDOException $x) { if (($x->errorInfo[1] ?? 0) === 1062) { return null; } throw $x; }
}
function hook_done(int $event, string $status, ?string $why = null): void { q('UPDATE webhook_events SET status = ?, error_message = ?, processed_at = UTC_TIMESTAMP() WHERE id = ?', [$status, $why === null ? null : mb_substr($why, 0, 500), $event]); }
/** Answers the provider at once and then goes on working. */
function hook_reply(string $text = 'ok'): void
{
    ignore_user_abort(true); set_time_limit(120); while (ob_get_level() > 0) { ob_end_clean(); } header('Content-Type: text/plain; charset=UTF-8'); header('Content-Length: ' . strlen($text)); header('Connection: close'); echo $text;
    if (function_exists('fastcgi_finish_request')) { fastcgi_finish_request(); } else { flush(); }
}

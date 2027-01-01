<?php
declare(strict_types=1);
/**
 * KUDIX MICRO BANKING: webhooks/contact.php
 * Takes the contact form of the public page (index.php), keeps the message and emails it to the KUDIX team.
 * Anyone may write, so it only ever adds a message: it shows no records and says nothing about the system. Limits stop floods.
 * Permission: none (public)
 */
const KUDIX_JOB = 'contact';
const KUDIX_WEBHOOK = true;
const KUDIX_IS_TENANT = false;

// KUDIX:BLOCK JOBCORE START
// Base for scheduled jobs and provider notices: configuration, PDO connection, log and audit. There is no signed-in person.

if (PHP_SAPI !== 'cli' && !defined('KUDIX_WEBHOOK')) { http_response_code(404); exit; } if (PHP_SAPI !== 'cli') { ini_set('display_errors', '0'); }
define('KUDIX_REQUEST_ID', bin2hex(random_bytes(8)));
define('KUDIX_PRIVATE_DIR', rtrim((string) (getenv('KUDIX_PRIVATE') ?: ($_SERVER['KUDIX_PRIVATE'] ?? dirname(__DIR__, 3) . '/kudix_private')), '/\\'));
error_reporting(E_ALL);
set_error_handler(static function (int $no, string $msg, string $file, int $line): bool { if (!(error_reporting() & $no)) { return false; } throw new ErrorException($msg, 0, $no, $file, $line); });

function kudix_log(string $level, string $message): void { error_log(gmdate('Y-m-d\TH:i:s\Z') . " [$level] [" . KUDIX_REQUEST_ID . '] ' . KUDIX_JOB . ' ' . str_replace(["\r", "\n"], ' ', $message) . "\n", 3, KUDIX_PRIVATE_DIR . '/logs/kudix-' . gmdate('Y-m-d') . '.log'); }

$config = is_file(KUDIX_PRIVATE_DIR . '/kudix.json') ? json_decode((string) file_get_contents(KUDIX_PRIVATE_DIR . '/kudix.json'), true) : null;
if (!is_array($config)) { if (PHP_SAPI !== 'cli') { http_response_code(503); exit; } fwrite(STDERR, "KUDIX is not set up yet. Run tools/setup.php first.\n"); exit(1); }
$isProduction = ($config['environment'] ?? 'production') !== 'development';
$db = new PDO(sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $config['db']['host'], (int) ($config['db']['port'] ?? 3306), $config['db']['name']), $config['db']['user'], $config['db']['password'],
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::ATTR_EMULATE_PREPARES => false]);
$db->exec("SET time_zone = '+00:00', sql_mode = 'STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'");

function q(string $sql, array $params = []): PDOStatement
{
    $s = $GLOBALS['db']->prepare($sql);
    foreach (array_values($params) as $i => $v) { $s->bindValue($i + 1, is_bool($v) ? (int) $v : $v, is_int($v) || is_bool($v) ? PDO::PARAM_INT : ($v === null ? PDO::PARAM_NULL : PDO::PARAM_STR)); }
    $s->execute(); return $s;
}
function date_style(): string { return $GLOBALS['kudixDateFormat'] ?? 'd M Y'; }
function flash(string $type, string $message): void { $GLOBALS['jobSaid'][] = $message; }
function input(string $name, int $max = 255, ?array $from = null): string { return ''; }
function one(string $sql, array $params = []): ?array { return q($sql, $params)->fetch() ?: null; }
function audit(string $action, string $result = 'success', array $o = []): void
{
    $json = static fn($v) => $v === null ? null : json_encode($v, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
    q("INSERT INTO audit_logs (tenant_id, branch_id, actor_type, actor_id, actor_name, action, target_type, target_id, result, reason, before_data, after_data, request_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", [$o['tenant_id'] ?? ($GLOBALS['kudixSystem'][0] ?? null), $o['branch_id'] ?? null, $o['actor'][0] ?? 'system', $o['actor'][1] ?? null, $o['actor'][2] ?? 'Job: ' . KUDIX_JOB, $action, $o['target_type'] ?? null, isset($o['target_id']) ? (string) $o['target_id'] : null, $result, $o['reason'] ?? null, $json($o['before'] ?? null), $json($o['after'] ?? null), KUDIX_REQUEST_ID]);
}
// KUDIX:BLOCK JOBCORE END

// KUDIX:BLOCK HOOKS START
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
// KUDIX:BLOCK HOOKS END

// KUDIX:BLOCK CREDENTIALS START
// Passwords, encrypted secrets, one-time codes and single-use links.

const KUDIX_ACCOUNT_TYPE = KUDIX_IS_TENANT ? 'tenant_user' : 'platform_admin';
const KUDIX_ACCOUNT_TABLE = KUDIX_IS_TENANT ? 'users' : 'platform_admins';

function app_key(): string { return base64_decode($GLOBALS['config']['app_key'], true); }
function keyed_hash(string $v): string { return hash_hmac('sha256', $v, app_key()); }

function encrypt_secret(string $plain, string $context): string
{
    $iv = random_bytes(12); $tag = '';
    $c = openssl_encrypt($plain, 'aes-256-gcm', app_key(), OPENSSL_RAW_DATA, $iv, $tag, $context, 16);
    if ($c === false) { throw new RuntimeException('Encryption failed'); }
    return 'v1:' . base64_encode($iv . $tag . $c);
}
function decrypt_secret(string $stored, string $context): string
{
    $b = str_starts_with($stored, 'v1:') ? base64_decode(substr($stored, 3), true) : false;
    $p = $b === false || strlen($b) < 28 ? false : openssl_decrypt(substr($b, 28), 'aes-256-gcm', app_key(), OPENSSL_RAW_DATA, substr($b, 0, 12), substr($b, 12, 16), $context);
    if ($p === false) { throw new RuntimeException('Stored secret could not be decrypted'); }
    return $p;
}

/** Returns a problem to show the user, or null when the password is acceptable. */
function password_problem(string $new, string $repeat, int $min, array $personal): ?string
{
    if ($new !== $repeat) { return 'The two passwords do not match.'; }
    if (mb_strlen($new) < $min) { return "Use at least $min characters."; }
    if (strlen($new) > 72) { return 'Use no more than 72 characters.'; }
    if (count(array_unique(mb_str_split(mb_strtolower($new)))) < 5) { return 'Use a less repetitive password.'; }
    $flat = preg_replace('/[^a-z0-9]/', '', strtolower($new));
    foreach (['password', 'qwerty', '12345678', 'letmein', 'welcome', 'kudix', 'microbanking'] as $w) { if (str_contains($flat, $w)) { return 'This password is too easy to guess. Avoid common words and patterns.'; } }
    // Words many people choose. A long password may hold one, but must not be made of them.
    if (strlen(trim(str_replace(['admin', 'manager', 'teller', 'cashier', 'ghana', 'accra', 'kumasi', 'jesus', 'nyame', 'football', 'chelsea', 'arsenal', 'iloveyou', 'money', 'bank', 'susu', 'savings', 'loan', 'abc', 'xyz', 'test', 'user', 'pass', 'login', 'secret', 'master', 'monday', 'friday', 'january', 'december'], '', preg_replace('/\d+/', '', $flat)))) < 4 && preg_match('/^[\x20-\x7e]*$/', $new)) { return 'This password is too easy to guess. Use a few unrelated words.'; }
    foreach ($personal as $p) {
        $p = preg_replace('/[^a-z0-9]/', '', strtolower((string) strtok((string) $p, '@')));
        if (strlen($p) >= 4 && str_contains($flat, $p)) { return 'Do not include your name, username or email address.'; }
    }
    return null;
}
/** Saves a password and ends the account's other sessions. Call inside a transaction. */
function save_password(array $a, string $new, ?int $keepSession): void
{
    q('UPDATE ' . KUDIX_ACCOUNT_TABLE . ' SET password_hash = ?, must_change_password = 0, password_changed_at = UTC_TIMESTAMP(), ' . "failed_logins = 0, locked_until = NULL, status = IF(status = 'invited','active',status) WHERE id = ?", [password_hash($new, PASSWORD_DEFAULT), $a['id']]);
    q("UPDATE auth_sessions SET revoked_at = UTC_TIMESTAMP(), revoke_reason = 'password changed' WHERE account_type = ? AND account_id = ? AND revoked_at IS NULL AND id <> ?", [KUDIX_ACCOUNT_TYPE, $a['id'], $keepSession ?? 0]);
    q('UPDATE auth_tokens SET used_at = UTC_TIMESTAMP() WHERE account_type = ? AND account_id = ? AND used_at IS NULL', [KUDIX_ACCOUNT_TYPE, $a['id']]);
}

/**
 * Tells the owner of an account that something about its security changed, at the bell and, when the institution sends staff notices by SMS, by phone.
 * Never write a password, code or link in it. Platform accounts have no bell; their owners see their sign-ins under "Account and security".
 */
function tell_owner(array $a, string $title, string $body): void
{
    if (KUDIX_IS_TENANT) { notify_user((int) $a['tenant_id'], (int) $a['id'], $title, $body, 'security.php'); }
}
/** Browser and system in words. */
function device_name(string $u): string
{
    $b = match (true) { str_contains($u, 'Edg/') => 'Edge', str_contains($u, 'Firefox/') => 'Firefox', str_contains($u, 'Chrome/') => 'Chrome', str_contains($u, 'Safari/') => 'Safari', default => 'Unknown browser' };
    return $b . ' on ' . match (true) { str_contains($u, 'Android') => 'Android', preg_match('/iPhone|iPad/', $u) === 1 => 'iOS', str_contains($u, 'Windows') => 'Windows', str_contains($u, 'Mac OS') => 'macOS', str_contains($u, 'Linux') => 'Linux', default => 'unknown system' };
}

// Time-based one-time codes (RFC 6238, SHA-1, 6 digits, 30 seconds).
function base32(string $raw): string
{
    $bits = ''; $out = '';
    foreach (str_split($raw) as $c) { $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT); }
    foreach (str_split($bits, 5) as $b) { $out .= 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[bindec(str_pad($b, 5, '0'))]; }
    return $out;
}
function totp(string $secret, int $step): string
{
    $h = hash_hmac('sha1', pack('J', $step), $secret, true); $o = ord($h[19]) & 15;
    return str_pad((string) ((unpack('N', substr($h, $o, 4))[1] & 0x7FFFFFFF) % 1000000), 6, '0', STR_PAD_LEFT);
}
/** Returns the matching time step, or null. Allows one step either side for clock drift. */
function totp_step(string $secret, string $code): ?int
{
    $now = intdiv(time(), 30); $found = null;
    for ($i = -1; $i <= 1; $i++) { if (hash_equals(totp($secret, $now + $i), $code)) { $found = $now + $i; } }
    return $found;
}
/** Checks an app code or recovery code. Each can be used once. */
function verify_second_factor(int $accountId, string $code): bool
{
    global $db;
    $code = strtoupper(preg_replace('/[\s-]/', '', $code));
    $own = !$db->inTransaction(); if ($own) { $db->beginTransaction(); }
    $row = one('SELECT id, secret_encrypted, recovery_hashes, last_used_step FROM auth_two_factor WHERE account_type = ? AND account_id = ? AND enabled_at IS NOT NULL FOR UPDATE', [KUDIX_ACCOUNT_TYPE, $accountId]);
    $ok = false;
    if ($row !== null && preg_match('/^\d{6}$/', $code)) {
        $step = totp_step(decrypt_secret($row['secret_encrypted'], KUDIX_ACCOUNT_TYPE . ':' . $accountId), $code);
        if ($step !== null && $step > (int) $row['last_used_step']) { q('UPDATE auth_two_factor SET last_used_step = ? WHERE id = ?', [$step, $row['id']]); $ok = true; }
    } elseif ($row !== null && preg_match('/^[A-Z2-7]{16}$/', $code)) {
        $list = json_decode((string) $row['recovery_hashes'], true) ?: [];
        $left = array_values(array_filter($list, static fn($h) => !hash_equals($h, keyed_hash("recovery:$accountId:$code"))));
        if (count($left) < count($list)) { q('UPDATE auth_two_factor SET recovery_hashes = ? WHERE id = ?', [json_encode($left), $row['id']]); $ok = true; }
    }
    if ($own) { $db->commit(); }
    return $ok;
}

/** Creates a single-use link and cancels earlier unused links. Only the hash is stored. */
function create_link(string $purpose, int $accountId, ?int $tenantId, int $minutes): string
{
    $token = bin2hex(random_bytes(32));
    q('UPDATE auth_tokens SET used_at = UTC_TIMESTAMP() WHERE account_type = ? AND account_id = ? AND used_at IS NULL', [KUDIX_ACCOUNT_TYPE, $accountId]);
    q('INSERT INTO auth_tokens (token_hash, purpose, account_type, account_id, tenant_id, expires_at, requested_ip) VALUES (?,?,?,?,?, DATE_ADD(UTC_TIMESTAMP(), INTERVAL ? MINUTE), ?)', [hash('sha256', $token), $purpose, KUDIX_ACCOUNT_TYPE, $accountId, $tenantId, $minutes, client_ip()]);
    return rtrim($GLOBALS['config']['app_url'], '/') . (KUDIX_IS_TENANT ? '/tenant' : '/super_admin') . '/reset_password.php?token=' . $token;
}
// KUDIX:BLOCK CREDENTIALS END

// KUDIX:BLOCK MAIL START
// Email through a mail server (SMTP), without other software.

/** Sends one plain-text email. $s: host, port, security (tls, ssl or none), username, password, from, from_name. $reply is the address that an answer goes to, when it is not the sender's. Returns [sent, what the server said, worth trying again]. */
function smtp_send(array $s, string $to, string $subject, string $body, string $id = '', bool $testOnly = false, string $reply = ''): array
{
    $line = static fn(string $v): string => trim(str_replace(["\r", "\n", "\0"], ' ', $v)); $host = (string) ($s['host'] ?? ''); $port = (int) ($s['port'] ?? 0); $mode = $s['security'] ?? 'tls'; $from = (string) ($s['from'] ?? '');
    if (filter_var($to, FILTER_VALIDATE_EMAIL) === false || filter_var($from, FILTER_VALIDATE_EMAIL) === false) { return [false, 'The sender or receiver address is not valid.', false]; }
    $local = !$GLOBALS['isProduction'] && !empty($GLOBALS['config']['allow_local_providers']) && $host === '127.0.0.1'; if (!$local && (!in_array($port, [25, 465, 587, 2525], true) || ($mode === 'none' && ($s['username'] ?? '') !== ''))) { return [false, 'Use port 465, 587, 2525 or 25, and tls or ssl when you sign in.', false]; }
    $all = filter_var($host, FILTER_VALIDATE_IP) ? [$host] : (gethostbynamel($host) ?: []); if ($all === []) { return [false, "The mail server $host was not found.", true]; }
    foreach ($all as $ip) { if (!$local && (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false || preg_match('/^(100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::ffff:|64:ff9b:)/i', $ip) === 1)) { return [false, "The mail server $host is not a public internet address.", false]; } }
    $safe = ['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => $host, 'SNI_enabled' => true, 'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT]; if ((string) ini_get('openssl.cafile') === '' && (string) ini_get('curl.cainfo') !== '') { $safe['cafile'] = (string) ini_get('curl.cainfo'); }
    $c = @stream_socket_client(($mode === 'ssl' ? 'ssl://' : 'tcp://') . $all[0] . ':' . $port, $no, $why, 10, STREAM_CLIENT_CONNECT, stream_context_create(['ssl' => $safe])); if ($c === false) { return [false, 'The mail server could not be reached: ' . $line((string) $why), true]; } stream_set_timeout($c, 20); $asked = false;
    $read = static function () use ($c): array { $text = ''; do { $l = fgets($c, 2048); if ($l === false) { return [0, 'The mail server stopped answering.']; } $text .= $l; } while (isset($l[3]) && $l[3] === '-' && strlen($text) < 65536); return [(int) substr($text, 0, 3), trim(preg_replace('/\s+/', ' ', $text))]; };
    $say = static function (string $v) use ($c, $read): array { @fwrite($c, $v . "\r\n"); return $read(); };
    $end = static function (bool $ok, string $said, bool $again) use ($c, $line): array { @fwrite($c, "QUIT\r\n"); fclose($c); return [$ok, mb_substr($line($said), 0, 300), $again]; };
    [$n, $said] = $read(); if ($n !== 220) { return $end(false, $said, true); } $me = preg_replace('/[^A-Za-z0-9.-]/', '', (string) (parse_url((string) ($GLOBALS['config']['app_url'] ?? ''), PHP_URL_HOST) ?: 'localhost')); [$n, $can] = $say("EHLO $me"); if ($n !== 250) { return $end(false, $can, true); }
    if ($mode === 'tls') { [$n, $said] = $say('STARTTLS'); if ($n !== 220 || @stream_socket_enable_crypto($c, true, $safe['crypto_method']) !== true) { return $end(false, 'The mail server did not start a secure connection.', false); } [$n, $can] = $say("EHLO $me"); }
    if (($s['username'] ?? '') !== '') {
        if (preg_match('/AUTH[ =][^\r\n]*\bPLAIN\b/i', $can)) { [$n, $said] = $say('AUTH PLAIN ' . base64_encode("\0" . $s['username'] . "\0" . ($s['password'] ?? ''))); }
        else { [$n, $said] = $say('AUTH LOGIN'); if ($n === 334) { [$n, $said] = $say(base64_encode($s['username'])); } if ($n === 334) { [$n, $said] = $say(base64_encode((string) ($s['password'] ?? ''))); } }
        if ($n !== 235) { return $end(false, "The mail server refused the username or password (answer $n).", $n === 0 || ($n >= 400 && $n < 500)); }
    }
    if ($testOnly) { return $end(true, 'The mail server accepted the connection' . (($s['username'] ?? '') !== '' ? ' and the sign-in.' : '.'), false); }
    [$n, $said] = $say("MAIL FROM:<$from>"); if ($n !== 250) { return $end(false, $said, $n < 500); } [$n, $said] = $say("RCPT TO:<$to>"); if ($n !== 250 && $n !== 251) { return $end(false, $said, $n < 500); } [$n, $said] = $say('DATA'); if ($n !== 354) { return $end(false, $said, $n < 500); }
    $word = static fn(string $v): string => preg_match('/^[\x20-\x7e]*$/', $v = $line($v)) ? $v : implode("\r\n ", array_map(static fn($p) => '=?UTF-8?B?' . base64_encode($p) . '?=', mb_str_split($v, 14))); $name = $line((string) ($s['from_name'] ?? ''));
    $mail = 'Date: ' . gmdate('D, d M Y H:i:s') . " +0000\r\nFrom: " . ($name !== '' ? (preg_match('/^[\x20-\x7e]*$/', $name) ? '"' . addcslashes($name, '"\\') . '"' : $word($name)) . ' ' : '') . "<$from>\r\n" . (filter_var($reply, FILTER_VALIDATE_EMAIL) !== false ? "Reply-To: <$reply>\r\n" : '') . "To: <$to>\r\nSubject: " . $word($subject) . "\r\nMessage-ID: <" . ($id !== '' ? preg_replace('/[^A-Za-z0-9.-]/', '', $id) : bin2hex(random_bytes(12))) . '@' . substr((string) strrchr($from, '@'), 1) . ">\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" . chunk_split(base64_encode($body), 76, "\r\n");
    [$n, $said] = $say(preg_replace('/^\./m', '..', rtrim($mail, "\r\n")) . "\r\n."); return $end($n === 250, $said, $n >= 400 && $n < 500);
}
/** The platform's mail server: from the private configuration file, or as the platform team saved it (encrypted) under Emails to institutions. */
function mail_server(): ?array
{
    $s = $GLOBALS['config']['mail'] ?? null; if (is_array($s) && !empty($s['host'])) { return $s; }
    $v = q("SELECT setting_value FROM platform_settings WHERE setting_key = 'mail_server'")->fetchColumn(); if (!is_string($v) || $v === '') { return null; }
    try { $s = json_decode(decrypt_secret($v, 'platform_mail'), true); } catch (Throwable) { kudix_log('error', 'The saved mail server can no longer be read. Enter it again.'); return null; }
    return is_array($s) && !empty($s['host']) ? $s : null;
}
/** Sends a sign-in or password email. It uses the platform's mail server. In development without one, it is written to the private outbox instead. */
function send_account_message(string $to, string $subject, string $body): bool
{
    $s = mail_server();
    if ($s !== null) { [$ok, $said] = smtp_send($s, $to, $subject, $body); if (!$ok) { kudix_log('error', "Email not sent ($subject): $said"); } return $ok; }
    if ($GLOBALS['isProduction']) { kudix_log('warning', "Email is not configured; message not sent: $subject"); return false; }
    $dir = KUDIX_PRIVATE_DIR . '/outbox'; if (!is_dir($dir)) { mkdir($dir, 0700, true); }
    return file_put_contents($dir . '/' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(4)) . '.txt', "To: $to\nSubject: $subject\n\n$body\n") !== false;
}
/** Sends the browser to a page first and works afterwards, so that how long it takes tells an outsider nothing. */
function answer_then(string $page, callable $work): never
{
    session_write_close(); ignore_user_abort(true); set_time_limit(90); while (ob_get_level() > 0) { ob_end_clean(); } header('Location: ' . $page, true, 303); header('Content-Length: 0'); header('Connection: close');
    if (function_exists('fastcgi_finish_request')) { fastcgi_finish_request(); } else { flush(); } $work(); exit;
}
// KUDIX:BLOCK MAIL END

// KUDIX:BLOCK CONTACT START
// Messages from the contact form of the public page: what they may be about, and sending them on to the KUDIX team by email.

const CONTACT_TOPICS = ['demo' => 'KUDIX for my institution', 'price' => 'Prices and plans', 'help' => 'Help with KUDIX', 'other' => 'Something else'];

/** The address that receives the messages, as the Super Admin entered it under Contact messages. Empty until then. */
function contact_address(): string { $v = q("SELECT setting_value FROM platform_settings WHERE setting_key = 'contact_email'")->fetchColumn(); return is_string($v) && filter_var($v, FILTER_VALIDATE_EMAIL) !== false ? $v : ''; }
/** Emails the messages that wait. Without an address or a mail server they simply go on waiting. Returns [sent, not sent]. */
function send_contact_messages(int $seconds, int $most = 50): array
{
    if ((int) q("SELECT GET_LOCK(CONCAT('kudix_contact_messages_', MD5(DATABASE())), 0)")->fetchColumn() !== 1) { return [0, 0]; }
    $began = time(); $done = $failed = 0;
    try {
        // An email whose sending was interrupted may have arrived, so it is never sent again by itself.
        q("UPDATE contact_messages SET mail_status = 'failed', server_answer = 'Sending was interrupted. It may have arrived.' WHERE mail_status = 'sending' AND updated_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 10 MINUTE)");
        $to = contact_address(); $server = $to === '' ? null : mail_server(); if ($server === null) { return [0, 0]; }
        foreach (q("SELECT id FROM contact_messages WHERE mail_status = 'waiting' AND next_attempt_at <= UTC_TIMESTAMP() ORDER BY next_attempt_at, id LIMIT $most")->fetchAll(PDO::FETCH_COLUMN) as $id) {
            if (time() - $began > $seconds) { break; } if (q("UPDATE contact_messages SET mail_status = 'sending', mail_attempts = mail_attempts + 1 WHERE id = ? AND mail_status = 'waiting'", [$id])->rowCount() !== 1) { continue; }
            $m = one('SELECT * FROM contact_messages WHERE id = ?', [$id]); if ($m === null) { continue; }
            $body = "Someone wrote to KUDIX with the contact form.\n\nName: {$m['name']}\n" . ($m['institution'] !== null ? "Institution: {$m['institution']}\n" : '') . ($m['email'] !== null ? "Email: {$m['email']}\n" : '') . ($m['phone'] !== null ? "Phone: {$m['phone']}\n" : '') . 'About: ' . (CONTACT_TOPICS[$m['topic']] ?? $m['topic']) . "\nReceived: " . $m['created_at'] . " UTC\n\n{$m['message']}\n\n--\n" . ($m['email'] !== null ? 'Answer this email to write to the person.' : 'This person left no email address. Please call them.') . ' KUDIX did not check who they are.';
            [$ok, $said, $again] = smtp_send($server, $to, 'KUDIX contact: ' . $m['name'] . ($m['institution'] !== null ? ', ' . $m['institution'] : ''), $body, "kudix-contact-$id", false, (string) $m['email']);
            if ($ok) { q("UPDATE contact_messages SET mail_status = 'sent', server_answer = ?, sent_to = ?, sent_at = UTC_TIMESTAMP() WHERE id = ?", [mb_substr($said, 0, 500), $to, $id]); $done++; continue; }
            $try = (int) $m['mail_attempts']; q('UPDATE contact_messages SET mail_status = ?, next_attempt_at = DATE_ADD(UTC_TIMESTAMP(), INTERVAL ? MINUTE), server_answer = ? WHERE id = ?', [$again && $try < 8 ? 'waiting' : 'failed', [1, 5, 30, 120, 360, 720, 1440, 1440][min($try, 8) - 1], mb_substr($said, 0, 500), $id]); $failed++;
        }
    } catch (PDOException $x) { if ($x->getCode() !== '42S02') { throw $x; } } // the database has not been upgraded to 1.7.3 yet
    finally { q("SELECT RELEASE_LOCK(CONCAT('kudix_contact_messages_', MD5(DATABASE())))"); }
    return [$done, $failed];
}
// KUDIX:BLOCK CONTACT END

header('X-Frame-Options: DENY'); header('Referrer-Policy: no-referrer'); header("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'"); header('X-Robots-Tag: noindex');
/** Tells the page how it went. The script of the page gets words; without a script the browser goes back to the form. */
function contact_answer(int $status, string $state, string $say): void
{
    while (ob_get_level() > 0) { ob_end_clean(); }
    if (str_contains((string) ($_SERVER['HTTP_ACCEPT'] ?? ''), 'application/json')) { $out = json_encode(['ok' => $state === 'sent', 'say' => $say], JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE); http_response_code($status); header('Content-Type: application/json; charset=UTF-8'); }
    else { $out = ''; http_response_code(303); header("Location: ../index.php?contact=$state#contact"); }
    header('Content-Length: ' . strlen($out)); header('Connection: close'); echo $out;
}
set_exception_handler(static function (Throwable $x): void { kudix_log('error', get_class($x) . ': ' . $x->getMessage() . ' at ' . $x->getFile() . ':' . $x->getLine()); if (!headers_sent()) { contact_answer(500, 'error', 'Your message could not be sent now. Please try again later.'); } });

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') { header('Location: ../index.php#contact', true, 303); exit; }
if ($isProduction && !is_https()) { contact_answer(403, 'error', 'Please open this page with https.'); exit; }
// Only the form of KUDIX itself: another website cannot make its visitors send messages here.
if (!in_array($_SERVER['HTTP_SEC_FETCH_SITE'] ?? 'same-origin', ['same-origin', 'none'], true)) { contact_answer(403, 'error', 'Please use the form on the KUDIX page.'); exit; }

$take = static function (string $k, int $max, bool $lines = false): string { $v = $_POST[$k] ?? ''; if (!is_string($v) || !mb_check_encoding($v, 'UTF-8')) { return ''; } $v = str_replace(["\r\n", "\r"], "\n", $v); $v = (string) preg_replace($lines ? '/[^\P{C}\n\t]/u' : '/\p{C}+|\s+/u', $lines ? '' : ' ', $v); return mb_substr(trim($v), 0, $max); };
$name = $take('name', 120); $institution = $take('institution', 150); $email = $take('email', 190); $phone = $take('phone', 40); $topic = $take('topic', 20); $message = $take('message', 3000, true);
// People never see this box. A program that fills in everything gives itself away; it is told that all is well.
if ($take('website', 200) !== '') { kudix_log('info', 'A contact message from a program was dropped, from ' . client_ip()); contact_answer(200, 'sent', 'Thank you.'); exit; }
$wrong = match (true) {
    mb_strlen($name) < 2 => 'Please enter your name.',
    mb_strlen($institution) < 2 => 'Please enter the name of your institution.',
    $email === '' && $phone === '' => 'Please enter your phone number or your email address, so that we can answer.',
    $email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL) === false => 'Please check your email address.',
    $phone !== '' && preg_match('/^\+?[\d\s().-]{9,40}$/', $phone) !== 1 || $phone !== '' && !in_array(strlen((string) preg_replace('/\D/', '', $phone)), range(9, 15), true) => 'Please check your phone number.',
    mb_strlen($message) < 10 => 'Please write your message in a few words.',
    default => null,
};
if ($wrong !== null) { contact_answer(422, 'check', $wrong); exit; }
if (!isset(CONTACT_TOPICS[$topic])) { $topic = 'other'; }

$ip = client_ip(); $id = null; $db->beginTransaction();
q("INSERT IGNORE INTO platform_settings (setting_key, setting_value, description) VALUES ('contact_email', '', 'Receives the messages of the contact form')"); q("SELECT id FROM platform_settings WHERE setting_key = 'contact_email' FOR UPDATE"); // one at a time, so that the limits hold
$n = one("SELECT COALESCE(SUM(ip_address = ? AND created_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 HOUR)), 0) AS hour, COALESCE(SUM(ip_address = ?), 0) AS day, COUNT(*) AS everyone FROM contact_messages WHERE created_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 DAY)", [$ip, $ip]);
$same = one('SELECT id FROM contact_messages WHERE ip_address = ? AND name = ? AND message = ? AND created_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 HOUR) LIMIT 1', [$ip, $name, $message]);
if ($same === null) {
    if ((int) $n['hour'] >= 5 || (int) $n['day'] >= 15 || (int) $n['everyone'] >= 300) { $db->rollBack(); kudix_log('warning', "Contact form: too many messages, from $ip"); contact_answer(429, 'busy', 'We received several messages from you already. Please try again later.'); exit; }
    q('INSERT INTO contact_messages (name, institution, email, phone, topic, message, ip_address) VALUES (?,?,?,?,?,?,?)', [$name, $institution, $email !== '' ? $email : null, $phone !== '' ? $phone : null, $topic, $message, $ip]);
}
$db->commit();
// The visitor gets the answer first. The email goes out afterwards, and the messages job tries again when it does not.
ignore_user_abort(true); set_time_limit(60); contact_answer(200, 'sent', 'Thank you. Your message has reached us, and we will answer you soon.'); if (function_exists('fastcgi_finish_request')) { fastcgi_finish_request(); } else { flush(); }
try { send_contact_messages(20, 5); } catch (Throwable $x) { kudix_log('error', 'Contact email: ' . get_class($x) . ': ' . $x->getMessage()); }

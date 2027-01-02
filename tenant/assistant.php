<?php
declare(strict_types=1);
/**
 * KUDIX MICRO BANKING: tenant/assistant.php
 * Answers the questions typed in the small chat window of every staff page: how something is done, who may do it, figures for any period, what waits for the person,
 * and the loan calculator. It can look up a customer and open the right page, already filled in.
 * It reads only. Nothing is recorded, approved or paid here, and questions are not stored.
 * General questions go to the AI model when the platform team has switched that on; see the block AI for what is sent.
 * Permission: signed in. Each figure needs the same permission, reach and plan module as the page it comes from.
 */
const KUDIX_PORTAL = 'tenant';
// KUDIX:BLOCK CORE START
// Configuration, errors, security headers, PDO connection, session, CSRF and audit.

const KUDIX_IS_TENANT = KUDIX_PORTAL === 'tenant';
define('KUDIX_REQUEST_ID', bin2hex(random_bytes(8)));
define('KUDIX_NONCE', base64_encode(random_bytes(18)));
// The private folder is outside the web root. The default suits W:\xamp\htdocs\kudix\<portal>.
define('KUDIX_PRIVATE_DIR', rtrim((string) (getenv('KUDIX_PRIVATE') ?: ($_SERVER['KUDIX_PRIVATE'] ?? dirname(__DIR__, 3) . '/kudix_private')), '/\\'));

ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

function e(mixed $v): string { return htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }

/** Detailed log for administrators. Never pass passwords, tokens or secrets here. */
function kudix_log(string $level, string $message): void
{
    $line = gmdate('Y-m-d\TH:i:s\Z') . " [$level] [" . KUDIX_REQUEST_ID . '] ' . basename((string) ($_SERVER['SCRIPT_NAME'] ?? '')) . ' ' . str_replace(["\r", "\n"], ' ', $message) . "\n";
    if (!@error_log($line, 3, KUDIX_PRIVATE_DIR . '/logs/kudix-' . gmdate('Y-m-d') . '.log')) { error_log($line); }
}

/** Stops with a plain, safe message. */
function kudix_stop(int $status, string $title, string $message): never
{
    while (ob_get_level() > 0) { ob_end_clean(); }
    if (!headers_sent()) { http_response_code($status); header('Content-Type: text/html; charset=UTF-8'); }
    echo '<!doctype html><html lang="en"' . (($_COOKIE['kudix_theme'] ?? '') === 'dark' ? ' data-theme="dark"' : '') . '><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . e($title) . ' | KUDIX</title><link rel="icon" type="image/png" href="../assets/images/icon-48.png"><link rel="stylesheet" href="../assets/vendor/bootstrap/bootstrap.min.css"><link rel="stylesheet" href="../assets/css/kudix.css?v=' . (int) @filemtime(dirname(__DIR__) . '/assets/css/kudix.css') . '"></head><body class="k-stop"><main><span class="k-plate is-kudix"><span class="k-logo"><img src="../assets/images/logo.png" width="880" height="323" alt="KUDIX Micro Banking"></span></span><h1>' . e($title) . '</h1><p>' . e($message) . '</p><p class="k-ref">Reference ' . KUDIX_REQUEST_ID . '</p><a class="btn btn-primary" href="dashboard.php">Go to dashboard</a></main></body></html>';
    exit;
}

set_error_handler(static function (int $no, string $msg, string $file, int $line): bool {
    if (!(error_reporting() & $no)) { return false; }
    throw new ErrorException($msg, 0, $no, $file, $line);
});
set_exception_handler(static function (Throwable $x): void {
    kudix_log('error', get_class($x) . ': ' . $x->getMessage() . ' at ' . $x->getFile() . ':' . $x->getLine());
    kudix_stop(500, 'Something went wrong', 'Your request could not be completed. Please try again, or give the reference below to support.');
});
ob_start();

$kudixFile = KUDIX_PRIVATE_DIR . '/kudix.json';
$config = is_file($kudixFile) ? json_decode((string) file_get_contents($kudixFile), true) : null;
if (!is_array($config) || empty($config['app_key']) || empty($config['db'])) {
    kudix_stop(503, 'KUDIX is not set up yet', 'The administrator needs to run the setup tool described in the installation guide.');
}
$isHttps = is_https();
$isProduction = ($config['environment'] ?? 'production') !== 'development';
if ($isProduction && !$isHttps) { kudix_stop(403, 'Secure connection required', 'Open this page using an address that starts with https://.'); }
// The platform area can be limited to KUDIX's own addresses ("platform_addresses" in the private configuration). Others are told nothing.
if (KUDIX_PORTAL === 'platform' && ($only = (array) ($config['platform_addresses'] ?? [])) !== [] && !address_in(client_ip(), $only)) { kudix_log('warning', 'Platform area refused for ' . client_ip()); kudix_stop(404, 'Page not found', 'Check the address and try again.'); }

header("Content-Security-Policy: default-src 'none'; script-src 'self' 'nonce-" . KUDIX_NONCE . "'; style-src 'self' 'nonce-" . KUDIX_NONCE . "'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
header_remove('X-Powered-By');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header('Cross-Origin-Opener-Policy: same-origin');
header('Cross-Origin-Resource-Policy: same-origin');
header('X-Permitted-Cross-Domain-Policies: none');
header('X-Robots-Tag: noindex, nofollow');
header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
header('Cache-Control: no-store');
if ($isHttps && $isProduction) { header('Strict-Transport-Security: max-age=31536000'); }

// Database connection for this page.
$db = new PDO(
    sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $config['db']['host'], (int) ($config['db']['port'] ?? 3306), $config['db']['name']),
    $config['db']['user'],
    $config['db']['password'],
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::ATTR_EMULATE_PREPARES => false]
);
$db->exec("SET time_zone = '+00:00', sql_mode = 'STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'");

/** Runs a prepared statement. SQL text must never contain user input. */
function q(string $sql, array $params = []): PDOStatement
{
    global $db;
    $s = $db->prepare($sql);
    foreach (array_values($params) as $i => $v) {
        $s->bindValue($i + 1, is_bool($v) ? (int) $v : $v, is_int($v) || is_bool($v) ? PDO::PARAM_INT : ($v === null ? PDO::PARAM_NULL : PDO::PARAM_STR));
    }
    $s->execute();
    return $s;
}
function one(string $sql, array $params = []): ?array { return q($sql, $params)->fetch() ?: null; }

/** True when an open page asks by itself for new figures. Such a request only reads: it never counts as activity and never changes the session. */
function live_request(): bool { return ($_SERVER['HTTP_X_KUDIX_LIVE'] ?? '') === '1' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'GET'; }

// Session. Each portal has its own cookie name, cookie path and storage folder.
$sessionDir = KUDIX_PRIVATE_DIR . '/sessions/' . KUDIX_PORTAL;
if (!is_dir($sessionDir) && !@mkdir($sessionDir, 0700, true) && !is_dir($sessionDir)) { throw new RuntimeException('Session folder is not writable'); }
// Several staff accounts can be open in one browser, each at its own address: tenant/ for the first, u2/ to u5/ for the others (see .htaccess).
// Each address has its own session cookie, so what one account does never lands in another.
$slot = static fn(string $k): int => (int) ($_SERVER[$k] ?? $_SERVER["REDIRECT_$k"] ?? 0);
define('KUDIX_SLOTS', KUDIX_IS_TENANT && $slot('KUDIX_SLOTS') === 1); define('KUDIX_SLOT', KUDIX_SLOTS ? min(5, max(1, $slot('KUDIX_SLOT'))) : 1);
/** The address of one of these places, for links and cookies. */
function slot_path(int $n): string { $home = rtrim(str_replace('\\', '/', dirname((string) $_SERVER['SCRIPT_NAME'])), '/'); return $n === 1 ? "$home/" : substr($home, 0, (int) strrpos($home, '/')) . "/u$n/"; }
function open_session(int $slot): void
{
    session_start([
        'save_path' => $GLOBALS['sessionDir'], 'use_strict_mode' => true, 'use_only_cookies' => true, 'gc_maxlifetime' => 86400,
        'cookie_lifetime' => 0, 'cookie_path' => slot_path($slot), 'cookie_secure' => $GLOBALS['isHttps'], 'cookie_httponly' => true, 'cookie_samesite' => 'Lax',
    ] + (live_request() ? ['read_and_close' => true] : []));
}
session_name('KUDIX_' . strtoupper(KUDIX_PORTAL)); open_session(KUDIX_SLOT);

function csrf_token(): string { return $_SESSION['csrf'] ??= bin2hex(random_bytes(32)); }
function csrf_field(): string { return '<input type="hidden" name="csrf" value="' . csrf_token() . '">'; }
/** Every POST calls this before doing anything else. */
function csrf_check(): void
{
    $sent = $_POST['csrf'] ?? '';
    if (!is_string($sent) || !isset($_SESSION['csrf']) || !hash_equals($_SESSION['csrf'], $sent)) {
        kudix_stop(419, 'This page has expired', 'Go back, refresh the page and try again. Nothing was changed.');
    }
}

function redirect(string $page): never { while (ob_get_level() > 0) { ob_end_clean(); } header('Location: ' . $page, true, 303); exit; }
function flash(string $type, string $message): void { $_SESSION['flash'][] = [$type, $message]; }
/** Reads a text field safely; arrays and invalid UTF-8 become an empty string. */
function input(string $name, int $max = 255, ?array $from = null): string
{
    $v = ($from ?? $_POST)[$name] ?? '';
    return is_string($v) && mb_check_encoding($v, 'UTF-8') ? mb_substr(trim($v), 0, $max) : '';
}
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
function client_agent(): string { return mb_substr(mb_scrub((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 'UTF-8'), 0, 255); }
/** Date style chosen by the institution. */
function date_style(): string { return $GLOBALS['kudixDateFormat'] ?? 'd M Y'; }
function local_time(?string $utc, ?string $format = null): string
{
    global $kudixTimezone;
    if ($utc === null || $utc === '') { return 'Never'; }
    return (new DateTimeImmutable($utc, new DateTimeZone('UTC')))->setTimezone(new DateTimeZone($kudixTimezone ?? 'Africa/Accra'))->format($format ?? date_style() . ', H:i');
}

/** Append-only audit event. Never include passwords, tokens or secrets. */
function audit(string $action, string $result = 'success', array $o = []): void
{
    // Work that KUDIX does by itself, such as posting a payment a provider confirmed, is recorded as the system's.
    $auto = $GLOBALS['kudixSystem'] ?? null; $a = $o['account'] ?? ($auto === null ? ($GLOBALS['kudixAccount'] ?? null) : null);
    $json = static fn($v) => $v === null ? null : json_encode($v, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
    q('INSERT INTO audit_logs (tenant_id, branch_id, actor_type, actor_id, actor_name, action, target_type, target_id, result, reason, before_data, after_data, ip_address, user_agent, request_id, support_grant_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', [
        $o['tenant_id'] ?? ($auto[0] ?? $a['tenant_id'] ?? null), $o['branch_id'] ?? null,
        $a === null ? 'system' : (KUDIX_IS_TENANT ? 'tenant_user' : 'platform_admin'), $a['id'] ?? null, $a['full_name'] ?? $auto[1] ?? null,
        $action, $o['target_type'] ?? null, isset($o['target_id']) ? (string) $o['target_id'] : null, $result, $o['reason'] ?? null,
        $json($o['before'] ?? null), $json($o['after'] ?? null), client_ip(), client_agent(), KUDIX_REQUEST_ID, $o['support_grant_id'] ?? null,
    ]);
}
// KUDIX:BLOCK CORE END

// KUDIX:BLOCK AUTH START
// Signed-in account, tenant resolution and permission checks.

/** Loads the account from the server-side session. The tenant never comes from the browser. */
function load_account(): ?array
{
    global $kudixTimezone;
    if (empty($_SESSION['auth_token'])) { return null; }
    $type = KUDIX_IS_TENANT ? 'tenant_user' : 'platform_admin';
    $s = one('SELECT id, account_id, tenant_id, TIMESTAMPDIFF(SECOND, last_seen_at, UTC_TIMESTAMP()) AS idle_seconds, TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(), expires_at) AS open_seconds
              FROM auth_sessions WHERE session_hash = ? AND account_type = ? AND revoked_at IS NULL AND expires_at > UTC_TIMESTAMP()',
             [hash('sha256', $_SESSION['auth_token']), $type]);
    if ($s === null) { return null; }

    if (KUDIX_IS_TENANT) {
        $a = one("SELECT u.id, u.tenant_id, u.username, u.full_name, u.email, u.must_change_password, u.password_changed_at,
                         t.name AS tenant_name, t.code AS tenant_code, t.status AS tenant_status, t.logo_path, c.brand_primary, c.date_format,
                         c.timezone, c.session_idle_minutes, c.require_two_factor, c.password_min_length, c.password_expiry_days
                  FROM users u JOIN tenants t ON t.id = u.tenant_id JOIN tenant_settings c ON c.tenant_id = u.tenant_id
                  WHERE u.id = ? AND u.tenant_id = ? AND u.status = 'active' AND t.status IN ('trial','active','grace','read_only')",
                 [$s['account_id'], $s['tenant_id']]);
    } else {
        $a = one("SELECT a.id, NULL AS tenant_id, a.email AS username, a.full_name, a.email, a.must_change_password, a.password_changed_at, a.platform_role_id,
                         r.name AS role_name, 'Africa/Accra' AS timezone, 20 AS session_idle_minutes, (SELECT setting_value FROM platform_settings WHERE setting_key = 'platform_two_factor') AS require_two_factor, 12 AS password_min_length, 90 AS password_expiry_days
                  FROM platform_admins a JOIN platform_roles r ON r.id = a.platform_role_id AND r.is_active = 1
                  WHERE a.id = ? AND a.status = 'active'", [$s['account_id']]);
        // These accounts reach every institution, so a live system asks for a second step unless the platform chose otherwise.
        if ($a !== null) { $a['require_two_factor'] = $a['require_two_factor'] === null ? (int) $GLOBALS['isProduction'] : (int) ($a['require_two_factor'] === '1'); }
    }
    if ($a === null || $s['idle_seconds'] > $a['session_idle_minutes'] * 60) {
        q("UPDATE auth_sessions SET revoked_at = UTC_TIMESTAMP(), revoke_reason = ? WHERE id = ? AND revoked_at IS NULL", [$a === null ? 'account unavailable' : 'idle timeout', $s['id']]);
        return null;
    }
    if ($s['idle_seconds'] >= 30 && !live_request()) { q('UPDATE auth_sessions SET last_seen_at = UTC_TIMESTAMP() WHERE id = ?', [$s['id']]); }
    $a['seconds_left'] = max(0, min($a['session_idle_minutes'] * 60 - (live_request() || $s['idle_seconds'] < 30 ? (int) $s['idle_seconds'] : 0), (int) $s['open_seconds']));

    // Permission code => widest data scope granted by any current role.
    $a['permissions'] = [];
    if (KUDIX_IS_TENANT) {
        $rank = ['own' => 1, 'branch' => 2, 'tenant' => 3];
        $rows = q("SELECT p.code, ur.data_scope FROM user_roles ur
                   JOIN roles r ON r.tenant_id = ur.tenant_id AND r.id = ur.role_id AND r.is_active = 1
                   JOIN role_permissions rp ON rp.tenant_id = r.tenant_id AND rp.role_id = r.id
                   JOIN permissions p ON p.id = rp.permission_id AND p.scope = 'tenant'
                   WHERE ur.tenant_id = ? AND ur.user_id = ? AND (ur.valid_from IS NULL OR ur.valid_from <= UTC_DATE()) AND (ur.valid_to IS NULL OR ur.valid_to >= UTC_DATE())", [$a['tenant_id'], $a['id']]);
        foreach ($rows as $r) {
            if ($rank[$r['data_scope']] > ($rank[$a['permissions'][$r['code']] ?? ''] ?? 0)) { $a['permissions'][$r['code']] = $r['data_scope']; }
        }
        $a['modules'] = q("SELECT limit_key FROM plan_limits WHERE limit_type = 'module' AND is_enabled = 1 AND plan_id = (SELECT plan_id FROM subscriptions WHERE tenant_id = ? AND status <> 'superseded' ORDER BY id DESC LIMIT 1)", [$a['tenant_id']])->fetchAll(PDO::FETCH_COLUMN);
        $a['branch_ids'] = q('SELECT branch_id FROM user_branches WHERE tenant_id = ? AND user_id = ?', [$a['tenant_id'], $a['id']])->fetchAll(PDO::FETCH_COLUMN);
    } else {
        foreach (q("SELECT p.code FROM platform_role_permissions rp JOIN permissions p ON p.id = rp.permission_id AND p.scope = 'platform' WHERE rp.platform_role_id = ?", [$a['platform_role_id']]) as $r) { $a['permissions'][$r['code']] = 'platform'; }
    }
    $a['session_id'] = (int) $s['id'];
    $a['two_factor'] = one('SELECT enabled_at FROM auth_two_factor WHERE account_type = ? AND account_id = ? AND enabled_at IS NOT NULL', [$type, $a['id']]) !== null;
    $kudixTimezone = $a['timezone']; $GLOBALS['kudixDateFormat'] = $a['date_format'] ?? null;
    return $a;
}
$kudixAccount = load_account();

/** Requires sign-in, and any overdue password change or two-factor setup. */
function require_login(bool $allowIncomplete = false): array
{
    $a = $GLOBALS['kudixAccount'];
    if ($a === null) {
        if (live_request()) { while (ob_get_level() > 0) { ob_end_clean(); } http_response_code(401); exit; }
        if (!empty($_SESSION['auth_token'])) { $_SESSION = []; session_regenerate_id(true); flash('warning', 'Your session has ended. Please sign in again.'); }
        redirect('login.php');
    }
    if (!$allowIncomplete && security_step_needed($a) !== null) { redirect('security.php'); }
    return $a;
}
function security_step_needed(array $a): ?string
{
    $expired = $a['password_expiry_days'] > 0 && $a['password_changed_at'] !== null && strtotime($a['password_changed_at'] . ' UTC') < time() - $a['password_expiry_days'] * 86400;
    if ($expired) { $d = (int) $a['password_expiry_days']; return 'Your password is ' . ($d === 90 ? 'three months' : $d . ' days') . ' old. Choose a new one to continue.'; }
    if ($a['must_change_password']) { return 'Choose your own password to continue.'; }
    if ($a['require_two_factor'] && !$a['two_factor']) { return (KUDIX_IS_TENANT ? 'Your institution requires' : 'Platform accounts need') . ' two-factor sign-in. Set it up to continue.'; }
    return null;
}
/** Changes whenever something is recorded in the audit log, so an open page knows when to ask for new figures. */
function live_mark(): string
{
    $t = $GLOBALS['kudixAccount']['tenant_id'] ?? null;
    return substr(hash('sha256', 'mark' . (KUDIX_IS_TENANT ? q('SELECT id FROM audit_logs WHERE tenant_id = ? ORDER BY created_at DESC, id DESC LIMIT 1', [$t]) : q('SELECT MAX(id) FROM audit_logs'))->fetchColumn()), 0, 16);
}
/** Whether the signed-in person may see a customer's photo. Needs id, branch_id, assigned_officer_id and created_by of a customer of this institution. */
function photo_visible(array $c): bool
{
    $a = $GLOBALS['kudixAccount']; $me = (int) $a['id'];
    // People at the counter need the photo to recognise a customer of any branch they may serve.
    if (array_filter(['savings_transactions.deposit', 'savings_transactions.withdraw', 'savings_transactions.transfer', 'loans.repay', 'susu_payouts.create'], 'can') !== []) { return true; }
    $scope = $a['permissions']['customers.view'] ?? '';
    if ($scope === 'tenant' || ($scope === 'branch' && in_array((int) $c['branch_id'], array_map('intval', $a['branch_ids']), true)) || ($scope === 'own' && in_array($me, [(int) $c['assigned_officer_id'], (int) $c['created_by']], true))) { return true; }
    // A collector sees the customers of the routes they walk now.
    return can('susu_collections.create') && one('SELECT s.id FROM susu_accounts s JOIN collector_assignments z ON z.tenant_id = s.tenant_id AND z.route_id = s.route_id AND z.collector_user_id = ? AND z.assigned_to IS NULL WHERE s.tenant_id = ? AND s.customer_id = ? LIMIT 1', [$me, $a['tenant_id'], $c['id']]) !== null;
}
/** Whether the person at the computer proved who they are in the last 15 minutes, now or with the password in the field "kudix_password". */
function proved(): bool
{
    if (time() - (int) ($_SESSION['proved_at'] ?? 0) < 900) { return true; } if (!is_string($_POST['kudix_password'] ?? null)) { return false; } $a = $GLOBALS['kudixAccount'];
    if (password_verify($_POST['kudix_password'], (string) q('SELECT password_hash FROM ' . (KUDIX_IS_TENANT ? 'users' : 'platform_admins') . ' WHERE id = ?', [$a['id']])->fetchColumn())) { $_SESSION['proved_at'] = time(); unset($_SESSION['confirm_fails'], $_POST['kudix_password']); return true; }
    audit('password.confirm_failed', 'denied');
    if (($_SESSION['confirm_fails'] = ($_SESSION['confirm_fails'] ?? 0) + 1) >= 5) { q("UPDATE auth_sessions SET revoked_at = UTC_TIMESTAMP(), revoke_reason = 'password checks failed' WHERE id = ?", [$a['session_id']]); redirect('login.php'); }
    return false;
}
/**
 * Asks for the password again before a sensitive change, such as staff access, roles or provider keys. It guards a computer that was left open.
 * One answer counts for 15 minutes, and signing in counts as an answer. What was filled in is kept and sent on. Call it after csrf_check(), and not on forms that send files.
 */
function confirm_person(): void
{
    if (proved()) { return; } $wrong = is_string($_POST['kudix_password'] ?? null);
    $keep = ''; $add = static function (string $name, mixed $v) use (&$add, &$keep): void { if (is_array($v)) { foreach ($v as $k => $x) { $add($name . '[' . $k . ']', $x); } } else { $keep .= '<input type="hidden" name="' . e($name) . '" value="' . e($v) . '">'; } };
    foreach ($_POST as $k => $v) { if (!in_array($k, ['kudix_password', 'csrf'], true)) { $add((string) $k, $v); } }
    http_response_code($wrong ? 422 : 200); page_start('Is it you?', 'This change affects security, so enter your password to go on.');
    echo '<section class="k-panel k-panel-form">' . ($wrong ? '<div class="alert alert-danger" role="alert"><i class="fa-solid fa-circle-exclamation" aria-hidden="true"></i><span>That password is not correct. Nothing was changed yet.</span></div>' : '') . '<form method="post">' . csrf_field() . $keep . '<label class="form-label" for="kudixPassword">Your password</label><input class="form-control mb-3" id="kudixPassword" name="kudix_password" type="password" autocomplete="current-password" required autofocus><button class="btn btn-primary">Continue</button> <a class="btn btn-link" href="' . e(basename((string) $_SERVER['SCRIPT_NAME'])) . '">Cancel</a></form><p class="k-empty mt-3 mb-0">You will not be asked again for 15 minutes.</p></section>';
    page_end(); exit;
}
function can(string $permission): bool { return isset($GLOBALS['kudixAccount']['permissions'][$permission]); }
/** Checked on every request, including POST, export and download. */
function require_permission(string $permission): string
{
    if (!can($permission)) {
        audit('access.denied', 'denied', ['target_type' => 'permission', 'target_id' => $permission]);
        kudix_stop(403, 'You do not have access', 'Your role does not include this action. Ask your administrator if you need it.');
    }
    return $GLOBALS['kudixAccount']['permissions'][$permission];
}
/** Blocks business changes while an institution's subscription is read-only, or when its plan leaves out the module. */
function require_writable_tenant(?string $module = null): void
{
    if ($module !== null && !in_array($module, $GLOBALS['kudixAccount']['modules'], true)) { kudix_stop(403, 'Not included in your plan', 'You can still view existing records. Contact KUDIX to add this to your plan.'); }
    if (KUDIX_IS_TENANT && $GLOBALS['kudixAccount']['tenant_status'] === 'read_only') { kudix_stop(403, 'Your institution is in read-only mode', 'You can still view and export records. Contact KUDIX to renew the subscription.'); }
}
// KUDIX:BLOCK AUTH END

// KUDIX:BLOCK LAYOUT START
// Page frame. Markup, styles and scripts of each screen stay in that screen's own file.

/** Address of the institution's own logo for the signed-in person, or null when it has none. */
function org_logo(): ?string { $p = KUDIX_PORTAL === 'platform' ? '' : (string) ($GLOBALS['kudixAccount']['logo_path'] ?? ''); return $p === '' ? null : 'download.php?type=logo&v=' . substr(md5($p), 0, 8); }
/** The institution's logo and the KUDIX logo beside each other, each on its white plate. Without an own logo the institution's initials take its place. */
function logo_pair(string $name, ?string $logo, string $class = ''): string
{
    return '<span class="k-pair ' . $class . '"><span class="k-plate">' . ($logo !== null ? '<img src="' . e($logo) . '" alt="' . e($name) . '">' : '<b aria-hidden="true">' . e(initials($name)) . '</b>') . '</span><span class="k-plate is-kudix">' . logo_html() . '</span></span>';
}
/** Both logos at the top of a receipt, certificate or agreement. */
function paper_logos(): string { $o = org_logo(); return '<span class="k-logos">' . ($o !== null ? '<img src="' . e($o) . '" alt="' . e((string) $GLOBALS['kudixAccount']['tenant_name']) . '">' : '') . '<img src="' . asset('images/logo.png') . '" alt="KUDIX Micro Banking"></span>'; }
/** Letterhead of every printed page: the institution with its logo on the left, KUDIX on the right. It is seen only on paper and in a PDF. */
function letterhead(): string
{
    $o = org_logo(); $i = KUDIX_PORTAL === 'platform' ? null : one('SELECT name, address, city, phone FROM tenants WHERE id = ?', [$GLOBALS['kudixAccount']['tenant_id']]);
    return '<div class="k-letter">' . ($o !== null ? '<img src="' . e($o) . '" alt="">' : '') . '<p>' . ($i === null ? '<strong>KUDIX platform</strong>' : '<strong>' . e($i['name']) . '</strong><br>' . e(implode(', ', array_filter([$i['address'], $i['city'], $i['phone']])))) . '</p><img src="' . asset('images/logo.png') . '" alt="KUDIX Micro Banking"></div>';
}
function logo_html(): string { return '<span class="k-logo"><img src="' . asset('images/logo.png') . '" width="880" height="323" alt="KUDIX Micro Banking"></span>'; }
/** The colour that the institution chose for the whole system, as six letters and digits, or '' for the KUDIX colour. A sign-in page takes that of the institution it is for. */
function own_colour(): string
{
    $a = $GLOBALS['kudixAccount'] ?? null; $c = strtolower(ltrim((string) ($a !== null ? ($a['brand_primary'] ?? '') : (function_exists('sign_in_place') ? (sign_in_place()['colour'] ?? '') : '')), '#'));
    return preg_match('/^[0-9a-f]{6}$/', $c) === 1 ? $c : '';
}
/** Address of a shared style sheet, in the institution's own colour when it chose one. theme.php changes every shade of it. */
function style_sheet(string $name): string
{
    $c = own_colour(); return $c === '' ? asset("css/$name") : "../theme.php?c=$c&amp;f=$name&amp;v=" . max((int) @filemtime(dirname(__DIR__) . "/assets/css/$name"), (int) @filemtime(dirname(__DIR__) . '/theme.php'));
}
/** Address of a shared static file. It changes when the file changes, so browsers never use an old copy. */
function asset(string $path): string { return '../assets/' . $path . '?v=' . (int) @filemtime(dirname(__DIR__) . '/assets/' . $path); }
/** Light or dark, as this person chose with the button in the top bar. The choice is kept in the browser. Sign-in pages always look the same. */
function theme_mark(): string { return ($_COOKIE['kudix_theme'] ?? '') === 'dark' ? ' data-theme="dark"' : ''; }
function html_head(string $title, bool $own = true): void
{
    echo '<!doctype html><html lang="en"' . ($own ? '' : theme_mark()) . '><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="theme-color" content="#' . (own_colour() ?: '003248') . '"><title>' . e($title) . ' | KUDIX Micro Banking</title><link rel="icon" type="image/png" sizes="48x48" href="' . asset('images/icon-48.png') . '"><link rel="icon" type="image/png" sizes="192x192" href="' . asset('images/icon-192.png') . '"><link rel="apple-touch-icon" href="' . asset('images/icon-192.png') . '"><link rel="preload" href="../assets/vendor/onest/onest-latin.woff2" as="font" type="font/woff2" crossorigin>'
        . '<link rel="stylesheet" href="../assets/vendor/bootstrap/bootstrap.min.css"><link rel="stylesheet" href="../assets/vendor/fontawesome/css/all.min.css"><link rel="stylesheet" href="' . style_sheet('kudix.css') . '"></head>';
}
/** What the last action did. On signed-in pages kudix.js turns each line into a mark that pops up; sign-in pages, and browsers without scripts, show the line. */
function show_flash(): void
{
    if (live_request()) { return; }
    $icons = ['success' => 'circle-check', 'danger' => 'circle-exclamation', 'warning' => 'triangle-exclamation', 'info' => 'circle-info'];
    foreach ($_SESSION['flash'] ?? [] as [$type, $text]) { echo '<div class="alert k-said alert-' . e($type) . '" data-said="' . e($type) . '" role="' . ($type === 'success' ? 'status' : 'alert') . '"><i class="fa-solid fa-' . ($icons[$type] ?? 'circle-info') . '" aria-hidden="true"></i><span>' . e($text) . '</span></div>'; }
    unset($_SESSION['flash']);
}
function initials(string $name): string { preg_match_all('/(?<!\S)\p{L}/u', $name, $x); return $x[0] === [] ? '' : mb_strtoupper($x[0][0] . (count($x[0]) > 1 ? end($x[0]) : '')); }
/** Address of a customer's photo, or null when there is none or the person may not see it. */
function photo_url(int|string|null $id): ?string
{
    static $known = []; $id = (int) $id;
    if ($id > 0 && !array_key_exists($id, $known)) {
        $c = KUDIX_IS_TENANT ? one('SELECT id, photo_path, branch_id, assigned_officer_id, created_by FROM customers WHERE tenant_id = ? AND id = ? AND photo_path IS NOT NULL', [$GLOBALS['kudixAccount']['tenant_id'], $id]) : null;
        $known[$id] = $c !== null && photo_visible($c) ? 'download.php?type=customer_photo&size=s&id=' . $id . '&v=' . substr(md5($c['photo_path']), 0, 8) : null;
    }
    return $known[$id] ?? null;
}
/** Small round picture of a customer: the photo when there is one and the person may see it, otherwise the initials. */
function customer_face(int|string|null $id, string $name): string
{
    $photo = photo_url($id);
    return '<span class="k-face is-f' . crc32($name) % 5 . '" aria-hidden="true">' . e(initials($name)) . ($photo !== null ? '<img src="' . e($photo) . '" alt="" width="36" height="36" loading="lazy" decoding="async">' : '') . '</span>';
}
/** A customer wherever one is mentioned: picture, name and a small second line. */
function who(int|string|null $id, ?string $name, ?string $more = '', string $href = ''): string
{
    return '<span class="k-who">' . customer_face($id, (string) $name) . '<span class="k-who-text">' . ($href !== '' ? '<a href="' . e($href) . '">' . e($name) . '</a>' : '<span>' . e($name) . '</span>') . ((string) $more !== '' ? '<small>' . e($more) . '</small>' : '') . '</span></span>';
}
/** An account number that opens the account of its customer: both balances and every entry. Plain text for someone who may not open it. */
function acc_link(int|string|null $id, ?string $number): string
{
    return $id === null || (string) $number === '' || !can('customers.view') || !can('loans.view') ? e((string) $number === '' ? '-' : $number) : '<a href="balance.php?customer=' . (int) $id . '" title="Open this account">' . e($number) . '</a>';
}
/** A row of figure cards. Each is [label, shown value, icon, colour, note, note colour, colour class of the value]. Colours: violet, green, red, amber, blue, ink. Note colours: good, bad, warn. */
function figure_cards(array $cards): void
{
    if ($cards === []) { return; }
    echo '<dl class="k-figures">';
    foreach ($cards as $c) { echo '<div class="is-' . $c[3] . '"><dt>' . e($c[0]) . '</dt><dd' . (($c[6] ?? '') !== '' ? ' class="' . $c[6] . '"' : '') . '>' . e($c[1]) . '</dd>' . (($c[4] ?? '') !== '' ? '<dd class="k-fig-note' . (($c[5] ?? '') !== '' ? ' is-' . $c[5] : '') . '">' . e($c[4]) . '</dd>' : '') . '<dd class="k-fig-icon" aria-hidden="true"><i class="fa-solid fa-' . $c[2] . '"></i></dd></div>'; }
    echo '</dl>';
}
/** Numbered steps on a line. $at is the step being done now, counted from 0; a number past the end means all are done. */
function path_steps(array $steps, int $at, bool $stopped = false): void
{
    echo '<ol class="k-path" aria-label="Progress">';
    foreach (array_values($steps) as $n => $s) { $now = $n === $at; echo '<li class="' . ($n < $at ? 'is-done' : ($now ? ($stopped ? 'is-stopped' : 'is-now') : '')) . '"' . ($now ? ' aria-current="step"' : '') . '><b>' . ($n < $at ? '<i class="fa-solid fa-check" aria-hidden="true"></i><span class="visually-hidden">Done</span>' : ($now && $stopped ? '<i class="fa-solid fa-xmark" aria-hidden="true"></i>' : sprintf('%02d', $n + 1))) . '</b><span>' . e($s) . '</span></li>'; }
    echo '</ol>';
}
/** The moving sky behind the sign-in and signed-out pages. */
function away_sky(): string { return '<div class="k-away-sky" aria-hidden="true">' . str_repeat('<span class="k-away-glow"></span>', 4) . str_repeat('<span class="k-away-spark"></span>', 14) . '</div>'; }
/** Frame for sign-in and password pages. */
function auth_start(string $title, string $lead): void
{
    html_head($title); $place = function_exists('sign_in_place') ? sign_in_place() : null; $where = KUDIX_IS_TENANT ? 'Institution workspace' : 'Platform administration';
    echo '<body class="k-auth k-away ' . (KUDIX_PORTAL === 'platform' ? 'is-platform' : 'is-tenant') . '">' . away_sky() . '<main class="k-auth-box k-glass"><div class="k-auth-head"><a class="k-away-mark k-auth-logo" href="../index.php" aria-label="KUDIX Micro Banking, about">' . logo_html() . '</a><p class="k-away-org k-auth-portal" data-where="' . $where . '">' . ($place !== null ? e($place['name']) : $where) . '</p><h1>' . e($title) . '</h1><p class="k-lead">' . e($lead) . '</p></div>';
    show_flash();
}
function auth_end(): void { echo '</main>' . chat_box(sign_in_help()) . '<script src="../assets/vendor/bootstrap/bootstrap.bundle.min.js"></script><script src="' . asset('js/kudix.js') . '"></script></body></html>'; }
/** The small assistant in the corner. On signed-in pages it asks assistant.php; on sign-in pages it holds its few answers itself, because nobody is known yet. */
function chat_box(?array $answers = null): string
{
    $icon = static fn(string $n): string => '<i class="fa-solid fa-' . $n . '" aria-hidden="true"></i>';
    return '<link rel="stylesheet" href="' . style_sheet('chat.css') . '"><div class="k-chat k-noprint" id="chat"' . ($answers === null ? ' data-key="' . substr(hash('sha256', 'chat' . csrf_token()), 0, 16) . '"' : '') . ' hidden><button type="button" class="k-chat-open" id="chatOpen" aria-expanded="false" aria-controls="chatBox" aria-label="Ask the KUDIX assistant" title="Ask the KUDIX assistant">' . $icon('comment-dots') . '</button>'
        . '<section class="k-chat-box" id="chatBox" role="dialog" aria-labelledby="chatName" hidden><header>' . $icon('comment-dots') . '<h2 id="chatName">KUDIX assistant</h2><button type="button" id="chatNew" aria-label="Start again" title="Start again">' . $icon('rotate-right') . '</button><button type="button" id="chatClose" aria-label="Close the assistant" title="Close">' . $icon('xmark') . '</button></header><div class="k-chat-talk" id="chatTalk" role="log" aria-live="polite" tabindex="0" aria-label="Conversation"></div>'
        . '<form id="chatForm" method="post" action="assistant.php">' . ($answers === null ? csrf_field() : '') . '<input type="text" name="q" maxlength="500" autocomplete="off" placeholder="Type your question" aria-label="Your question" required><button type="submit" aria-label="Send" title="Send">' . $icon('paper-plane') . '</button></form></section></div>'
        . ($answers === null ? '' : '<script type="application/json" id="chatAnswers">' . json_encode($answers, JSON_THROW_ON_ERROR | JSON_HEX_TAG | JSON_HEX_AMP | JSON_UNESCAPED_UNICODE) . '</script>') . '<script src="' . asset('js/chat.js') . '"></script>';
}
/** Questions people ask before they are signed in: [question, other words, answer, links]. */
function sign_in_help(): array
{
    if (KUDIX_PORTAL === 'platform') { return ['hello' => 'Hello. I can help with signing in.', 'topics' => [
        ['I forgot my password', 'reset lost password remember', 'Choose "Forgot your password?" and follow the link in the email.', [['Forgot your password?', 'forgot_password.php']]],
        ['I work at an institution', 'wrong page staff bank savings', 'This page is only for the KUDIX team. Staff of institutions have their own sign-in page.', [['Staff sign-in', '../tenant/login.php']]],
        ['My code is not accepted', 'two factor authenticator code phone wrong time', 'Check that the clock of your phone is set automatically, then use the newest code. Without your phone, ask a colleague of the platform team who manages accounts.', []]]]; }
    return ['hello' => 'Hello. I can help with signing in.', 'topics' => [
        ['I forgot my password', 'reset lost password remember', 'Choose "Forgot your password?" and enter the email address or code of your institution and your username. KUDIX sends a link to your own email address, and you choose a new password with it. The link works for 30 minutes. If nothing arrives, look in the spam folder. If no email address is recorded for you, ask your manager to set a new password for you.', [['Forgot your password?', 'forgot_password.php']]],
        ['What do I enter as the institution?', 'institution code email short name', 'The email address of your institution, or its short code. Both are the same for all your colleagues. Your manager gave them to you with your username.', []],
        ['I am locked out', 'locked blocked many wrong attempts unlock', 'After several wrong passwords the account is locked for a while. Wait and try again, or ask your administrator to unlock it.', []],
        ['My code is not accepted', 'two factor authenticator code phone wrong time lost', 'Check that the clock of your phone is set automatically, then use the newest code. If you lost the phone, your administrator can turn two-factor sign-in off after checking who you are.', []],
        ['Where do I manage all institutions?', 'platform super admin administrator owner add institution tenants several companies kudix team', 'That is done in the platform area, which has its own sign-in with an email address. An account of one institution cannot open it. After signing in there, choose Institutions in the menu.', [['Platform sign-in', '../super_admin/login.php']]],
        ['I am a customer', 'customer savings loan balance account online', 'Only staff sign in here. For your balance or your loan, please visit or call your institution.', []]]];
}

/** Reminder shown to administrators in the last 7 days of a period and during grace. */
function renewal_notice(int $tenantId): ?string
{
    $s = one("SELECT status, current_period_end, grace_ends_on, cancelled_at FROM subscriptions WHERE tenant_id = ? AND status IN ('trial','active','grace') ORDER BY id DESC LIMIT 1", [$tenantId]);
    if ($s === null) { return null; }
    $zone = (string) (q("SELECT setting_value FROM platform_settings WHERE setting_key = 'default_timezone'")->fetchColumn() ?: 'Africa/Accra');
    $today = new DateTimeImmutable((new DateTimeImmutable('now', new DateTimeZone($zone)))->format('Y-m-d')); $show = static fn(string $d): string => (new DateTimeImmutable($d))->format(date_style());
    if ($s['status'] === 'grace' && $s['grace_ends_on'] !== null) { return 'Your KUDIX subscription is unpaid. Access becomes read-only after ' . $show($s['grace_ends_on']) . '.'; }
    $end = new DateTimeImmutable($s['current_period_end']);
    if ($end > $today->modify('+7 days')) { return null; }
    if ($s['cancelled_at'] !== null) { return 'Your KUDIX subscription is cancelled. Access becomes read-only after ' . $show($s['current_period_end']) . '.'; }
    return ($s['status'] === 'trial' ? 'Your free trial' : 'Your paid KUDIX period') . ' ends on ' . $show($s['current_period_end']) . '. Pay the next invoice to continue.';
}
/** Whether the only accounts this person works with are guaranteed funds, as for the General Manager, the accountant and the officers. */
function gf_only(): bool
{
    static $only = null; return $only ??= !q("SELECT EXISTS (SELECT 1 FROM roles r JOIN role_permissions x ON x.tenant_id = r.tenant_id AND x.role_id = r.id JOIN permissions p ON p.id = x.permission_id AND p.code IN ('savings_products.view','savings_accounts.create','savings_transactions.transfer','susu_accounts.view','fixed_deposits.view') WHERE r.tenant_id = ? AND r.is_active = 1)", [(int) ($GLOBALS['kudixAccount']['tenant_id'] ?? 0)])->fetchColumn();
}
/** With the three roles, whether the signed-in person decides over the guaranteed fund of this branch: the General Manager. Only they pay it back to a customer, and their own entries need no request. */
function gf_approver(int $branch): bool
{
    if (!gf_only()) { return false; } foreach (['approvals.approve', 'savings_transactions.approve'] as $k) { $s = $GLOBALS['kudixAccount']['permissions'][$k] ?? ''; if ($s !== 'tenant' && !($s === 'branch' && in_array($branch, array_map('intval', $GLOBALS['kudixAccount']['branch_ids']), true))) { return false; } } return true;
}
/** Whether the short menu is grouped by category, as for the General Manager and the accountant. An officer has few pages and sees them side by side. */
function menu_grouped(): bool { return can('approvals.approve') || can('loan_applications.approve'); }
/** Loan applications that the signed-in person may approve or refuse now, oldest first. Never those they made. The members of a group loan are one entry. */
function loans_to_decide(int $t): array
{
    $a = $GLOBALS['kudixAccount']; $s = $a['permissions']['loan_applications.approve'] ?? null; if ($s === null || !in_array('loans', $a['modules'], true)) { return []; } $ids = $a['branch_ids'] ?: [0]; $me = $a['id'];
    return q("SELECT MIN(a.id) AS id, a.group_loan_id, MIN(COALESCE(g.reference, a.application_number)) AS application_number, SUM(a.requested_amount) AS requested_amount, MIN(a.submitted_at) AS submitted_at, MIN(COALESCE(g.customer_id, a.customer_id)) AS customer_id, MIN(COALESCE(y.display_name, c.display_name)) AS display_name, COUNT(*) AS members, MIN(p.name) AS product, MIN(u.full_name) AS maker FROM loan_applications a LEFT JOIN group_loans g ON g.tenant_id = a.tenant_id AND g.id = a.group_loan_id LEFT JOIN customers y ON y.tenant_id = g.tenant_id AND y.id = g.customer_id JOIN customers c ON c.tenant_id = a.tenant_id AND c.id = a.customer_id JOIN loan_products p ON p.tenant_id = a.tenant_id AND p.id = a.loan_product_id LEFT JOIN users u ON u.tenant_id = a.tenant_id AND u.id = a.created_by LEFT JOIN loan_product_stages s ON s.tenant_id = a.tenant_id AND s.id = a.current_stage_id
        WHERE a.tenant_id = ? AND a.status = 'in_review' AND a.created_by <> ? AND (s.role_id IS NULL OR s.role_id IN (SELECT r.role_id FROM user_roles r WHERE r.tenant_id = a.tenant_id AND r.user_id = ? AND (r.valid_from IS NULL OR r.valid_from <= UTC_DATE()) AND (r.valid_to IS NULL OR r.valid_to >= UTC_DATE()))) AND NOT EXISTS (SELECT 1 FROM loan_approvals z WHERE z.tenant_id = a.tenant_id AND z.loan_application_id = a.id AND z.decided_by = ? AND z.decision = 'approved' AND z.created_at >= a.submitted_at)"
        . ($s === 'tenant' ? '' : ' AND a.branch_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')') . ' GROUP BY a.group_loan_id, IF(a.group_loan_id IS NULL, a.id, 0) ORDER BY MIN(a.submitted_at), MIN(a.id) LIMIT 100', [$t, $me, $me, $me, ...($s === 'tenant' ? [] : $ids)])->fetchAll();
}
/** Pages where money is typed in. They ask again about an amount above the limit under Rules. Pages that only set limits do not. */
const LARGE_PAGES = ['take_deposit', 'counter', 'loan_repay', 'loan', 'loan_apply', 'group_apply', 'group_loan', 'loan_application', 'expense', 'salaries', 'other_income', 'cash', 'cash_transfer', 'cash_differences', 'till', 'vault', 'transfer', 'journal_new', 'deposit_open', 'payment_new', 'payment_reconcile', 'bank_statement', 'interest_corrections', 'savings_account', 'savings_open', 'susu_open', 'susu_account', 'susu_payout', 'collect', 'remittances'];
function large_mark(): string
{
    if (!KUDIX_IS_TENANT || !function_exists('policy') || !in_array(basename((string) $_SERVER['SCRIPT_NAME'], '.php'), LARGE_PAGES, true)) { return ''; } $t = (int) $GLOBALS['kudixAccount']['tenant_id'];
    $top = policy($t, 'amount.warn', '9999-12-31'); return $top === '' || bccomp($top, '0', 4) <= 0 ? '' : ' data-warn="' . e(bcadd($top, '0', 2)) . '" data-currency="' . e((string) q('SELECT currency FROM tenant_settings WHERE tenant_id = ?', [$t])->fetchColumn()) . '"';
}
/** Frame for signed-in pages: top bar with menus, then the page. A page about one customer passes [ID, name] to show the picture beside the title. Items before the first heading stand alone; the others open from their heading. */
function page_start(string $title, string $lead = '', ?array $customer = null): void
{
    $a = $GLOBALS['kudixAccount']; $here = basename((string) $_SERVER['SCRIPT_NAME']); $gf = KUDIX_IS_TENANT && gf_only();
    $menu = KUDIX_IS_TENANT
        ? [['dashboard.php', 'Dashboard', 'gauge-high', 'dashboard.view'], $gf ? ['take_deposit.php', 'Deposits', 'money-bill-transfer', ['savings_transactions.deposit', 'loans.repay']] : ['counter.php', 'Counter', 'money-bill-transfer', ['savings_transactions.deposit', 'savings_transactions.withdraw', 'savings_transactions.transfer'], 'savings'], ['customers.php', 'Customers', 'address-book', 'customers.view'], ['balance.php', 'Balance check', 'scale-balanced', 'loans.view', 'loans'], ['approvals.php', 'Approvals', 'circle-check', 'approvals.view'],
            ['', $gf ? 'Guaranteed fund' : 'Savings'], ['savings_accounts.php', $gf ? 'Guaranteed fund accounts' : 'Savings accounts', $gf ? 'shield-halved' : 'piggy-bank', 'savings_accounts.view', 'savings'], ['savings_transactions.php', $gf ? 'Guaranteed fund transactions' : 'Transactions', 'receipt', 'savings_transactions.view', 'savings'], ...($gf ? [['counter.php', 'Guaranteed fund withdrawal', 'hand-holding-dollar', 'savings_transactions.withdraw', 'savings']] : []), ['fixed_deposits.php', 'Fixed deposits', 'vault', 'fixed_deposits.view', 'fixed_deposits'], ['savings_products.php', 'Savings products', 'sliders', 'savings_products.view', 'savings'], ['deposit_products.php', 'Deposit products', 'list-check', 'fixed_deposits.edit', 'fixed_deposits'],
            ['', 'Cash'], ['till.php', 'My till', 'cash-register', 'teller_sessions.open', 'savings'], ...($gf ? [] : [['take_deposit.php', 'Guaranteed fund and loan deposits', 'money-bill-transfer', ['savings_transactions.deposit', 'loans.repay'], 'loans']]), ['call_over.php', 'Call over report', 'clipboard-check', 'deposit_checks.view'], ['cash.php', 'Tills and vaults', 'cash-register', ['tellers.view', 'cash.view', 'teller_sessions.view'], 'savings'], ['cash_book.php', 'Cash book', 'book', 'cash.view', 'savings'], ['deposit_reconcile.php', 'Deposit reconciliation', 'check-double', 'deposit_checks.view'], ['transfer.php', 'Transfer a wrong entry', 'right-left', 'fund_transfers.create'], ['day_close.php', 'Day close', 'calendar-check', 'periods.view'], ['closed_days.php', 'Closed days', 'calendar-week', 'periods.view'], ['payments.php', 'Payments', 'mobile-screen', 'payments.view', 'payments'], ['payment_reconcile.php', 'Provider reconciliation', 'right-left', 'payments.reconcile', 'payments'],
            ['', 'Susu'], ['collect.php', 'Collect', 'hand-holding-dollar', 'susu_collections.create', 'susu'], ['susu_payout.php', 'Pay out', 'money-bill-wave', 'susu_payouts.create', 'susu'], ['susu_accounts.php', 'Susu accounts', 'book-open', 'susu_accounts.view', 'susu'], ['remittances.php', 'Collector cash', 'wallet', 'remittances.view', 'susu'], ['routes.php', 'Routes', 'route', 'routes.view', 'susu'], ['field_monitor.php', 'Field monitor', 'satellite-dish', 'susu_collections.view', 'susu'], ['susu_report.php', 'Susu report', 'chart-column', 'susu_collections.view', 'susu'], ['susu_products.php', 'Susu products', 'list-check', 'susu_products.view', 'susu'],
            ['', 'Loans'], ['loan_applications.php', 'Applications', 'file-signature', 'loan_applications.view', 'loans'], ...(can('loans.approve') || can('reports_cash.view') ? [['disbursements.php', 'Disbursement', 'money-check-dollar', 'loans.view', 'loans']] : []), ['loans.php', 'Loans', 'hand-holding-hand', 'loans.view', 'loans'], ['groups.php', 'Groups', 'people-group', 'customers.view', 'loans'], ['loan_repay.php', $gf ? 'Pay off from guaranteed fund' : 'Take repayment', 'coins', $gf ? ['loans.repay', 'loans.approve'] : 'loans.repay', 'loans'], ['credit_officers.php', 'Officers and PAR', 'user-tie', 'loans.view', 'loans'], ['loan_report.php', 'Loan report', 'chart-pie', 'loans.view', 'loans'], ['loan_products.php', 'Loan products', 'sliders', 'loan_products.view', 'loans'],
            ['', 'Expenses'], ['expenses.php', 'Expenses', 'file-invoice-dollar', 'expenses.view', 'expenses'], ['salaries.php', 'Salaries', 'sack-dollar', 'salaries.view', 'expenses'], ['other_income.php', 'Other income', 'circle-dollar-to-slot', 'other_income.view', 'expenses'], ['budgets.php', 'Budgets', 'bullseye', 'budgets.view', 'expenses'], ['expense_report.php', 'Spending report', 'chart-column', 'expenses.view', 'expenses'], ['expense_setup.php', 'Categories and suppliers', 'tags', 'expenses.view', 'expenses'],
            ['', 'Accounting'], ['accounting.php', 'Accounting overview', 'scale-balanced', ['journals.view', 'accounts.view', 'reports_financial.view'], 'accounting'], ['journals.php', 'Journals', 'book-journal-whills', 'journals.view', 'accounting'], ['chart_of_accounts.php', 'Chart of accounts', 'sitemap', 'accounts.view', 'accounting'], ['financial_statements.php', 'Financial statements', 'file-lines', 'reports_financial.view', 'accounting'], ...(can('cash.transfer') || can('cash.approve') || can('reports_cash.view') ? [['vault.php', 'Vault', 'vault', 'cash.view', 'savings']] : []), ['bank_accounts.php', 'Bank reconciliation', 'building-columns', 'bank_accounts.view', 'accounting'], ['reconciliations.php', 'Reconciliations', 'check-double', 'reconciliations.view', 'accounting'], ['cash_differences.php', 'Shortages and overages', 'plus-minus', 'journals.view', 'accounting'], ['loan_provisions.php', 'Loan provisions', 'umbrella', 'journals.view', 'accounting'], ['interest_corrections.php', 'Interest corrections', 'pen-to-square', 'savings_interest.post', 'accounting'], ['periods.php', 'Periods', 'calendar-days', 'periods.view', 'accounting'], ['posting_accounts.php', 'Posting accounts', 'arrows-split-up-and-left', 'gl_mappings.view', 'accounting'],
            ['', 'Reports'], ['reports.php', 'All reports', 'chart-column', ['reports_customers.view', 'reports_savings.view', 'reports_loans.view', 'reports_cash.view', 'reports_financial.view']], ['analytics.php', '12-month trends', 'chart-line', ['reports_customers.view', 'reports_savings.view', 'reports_loans.view', 'reports_financial.view']],
            ['', 'Administration'], ['branches.php', 'Branches', 'code-branch', 'branches.view'], ['areas.php', 'Areas', 'map-location-dot', 'areas.view'], ['staff.php', 'Staff', 'users', 'staff.view'], ['security_check.php', 'Security check', 'shield-halved', ['staff.view', 'audit.view']], ['roles.php', 'Roles', 'user-shield', 'roles.view'], ['settings.php', 'Settings', 'gear', 'settings.view'], ['rules.php', 'Rules', 'list-check', 'settings.view'], ['subscription.php', 'Subscription', 'file-invoice', 'settings.view'], ['messages.php', 'Messages', 'message', 'messages.view'], ['sms_settings.php', 'SMS', 'comment-sms', 'integrations.view'], ['integrations.php', 'Connections', 'plug', 'integrations.view', 'payments'], ['support.php', 'Support', 'life-ring', 'support.view'], ['audit_logs.php', 'Audit log', 'clipboard-list', 'audit.view']]
        : [['dashboard.php', 'Dashboard', 'gauge-high', 'platform_dashboard.view'], ['tenants.php', 'Institutions', 'building-columns', 'platform_tenants.view'], ['institution_changes.php', 'Change requests', 'file-circle-check', 'platform_tenants.view'],
            ['', 'Revenue'], ['subscriptions.php', 'Subscriptions', 'rotate', 'platform_subscriptions.view'], ['billing.php', 'Billing', 'file-invoice', 'platform_billing.view'], ['plans.php', 'Plans', 'layer-group', 'platform_plans.view'], ['reports.php', 'Reports', 'chart-column', 'platform_reports.view'],
            ['', 'Support'], ['contact_messages.php', 'Contact messages', 'inbox', 'platform_tickets.view'], ['tickets.php', 'Support tickets', 'life-ring', 'platform_tickets.view'], ['support_access.php', 'Support access', 'key', 'platform_support_access.view'], ['announcements.php', 'Announcements', 'bullhorn', 'platform_announcements.view'], ['institution_emails.php', 'Emails to institutions', 'envelope', 'platform_settings.view'],
            ['', 'Administration'], ['admins.php', 'Platform team', 'users-gear', 'platform_admins.view'], ['sms_settings.php', 'SMS', 'comment-sms', 'platform_settings.view'], ['providers.php', 'Providers', 'plug', 'platform_settings.view'], ['ai_settings.php', 'Assistant', 'comment-dots', 'platform_settings.view'], ['health.php', 'System health', 'heart-pulse', 'platform_settings.view'], ['settings.php', 'Settings', 'gear', 'platform_settings.view'], ['audit_logs.php', 'Audit log', 'clipboard-list', 'platform_audit.view']];
    // An institution that works only with loans and the guaranteed fund sees a short menu. Every other page stands on Find a task.
    $GLOBALS['kudixPages'] = []; if ($gf) {
        $all = []; $under = ''; foreach ($menu as $m) { if ($m[0] === '') { $under = $m[1]; continue; } $all[$m[0]] ??= $m; $GLOBALS['kudixPages'][$under !== '' ? $under : 'Everyday'][$m[0]] = $m; } $menu = [];
    $lists = menu_grouped() ? ['' => ['dashboard.php' => '', 'take_deposit.php' => 'Deposit', 'approvals.php' => ''],
        'Customers' => ['customers.php' => 'All customers', 'groups.php' => 'Groups', 'balance.php' => 'Reconcile', 'counter.php' => '', 'savings_accounts.php' => '', 'savings_transactions.php' => ''],
        'Loans' => ['loan_applications.php' => 'Loan applications', 'disbursements.php' => '', 'loans.php' => 'All loans', 'loan_repay.php' => '', 'credit_officers.php' => '', 'loan_products.php' => ''],
        'Cash' => ['cash.php' => 'Tills', 'till.php' => '', 'call_over.php' => 'Call over', 'transfer.php' => ''],
        'Closing' => ['day_close.php' => '', 'closed_days.php' => '', 'periods.php' => 'Month/year close'],
        'Accounts' => ['expenses.php' => '', 'salaries.php' => '', 'other_income.php' => '', 'vault.php' => '', 'bank_accounts.php' => '', 'cash_book.php' => '', 'journals.php' => '', 'chart_of_accounts.php' => '', 'financial_statements.php' => ''],
        'Settings' => ['branches.php' => '', 'areas.php' => '', 'staff.php' => '', 'roles.php' => '', 'settings.php' => '', 'sms_settings.php' => '', 'audit_logs.php' => ''],
        'More' => ['reports.php' => 'Reports', 'support.php' => '']]
        : ['' => ['dashboard.php' => '', 'take_deposit.php' => 'Deposit', 'customers.php' => '', 'groups.php' => 'Groups', 'loan_applications.php' => 'Applications', 'loans.php' => '', 'credit_officers.php' => 'PAR', 'call_over.php' => 'Call over', 'balance.php' => 'Reconcile', 'day_close.php' => ''],
        'More' => ['till.php' => '', 'savings_accounts.php' => '', 'savings_transactions.php' => '', 'loan_repay.php' => '', 'loan_products.php' => '', 'reports.php' => 'Reports', 'support.php' => '']];
    foreach ($lists as $under => $list) { if ($under !== '') { $menu[] = ['', $under]; } foreach ($list as $to => $as) { if (isset($all[$to])) { $menu[] = [$to, $as !== '' ? $as : $all[$to][1]] + $all[$to]; } } }
    $menu[] = ['guide.php', 'All tasks', 'circle-question', null];
    }
    $new = KUDIX_IS_TENANT
        ? [['customer_add.php', 'Customer', 'user-plus', 'customers.create'], ['savings_open.php', 'Savings account', 'piggy-bank', 'savings_accounts.create', 'savings'], ['deposit_open.php', 'Fixed deposit', 'vault', 'fixed_deposits.create', 'fixed_deposits'], ['susu_open.php', 'Susu account', 'book-open', 'susu_accounts.create', 'susu'], ['loan_apply.php', 'Loan application', 'file-signature', 'loan_applications.create', 'loans'], ['group_apply.php', 'Group loan', 'people-group', 'loan_applications.create', 'loans'], ['payment_new.php', 'Payment', 'mobile-screen', 'payments.create', 'payments'], ['expense.php?new=1', 'Expense', 'file-invoice-dollar', 'expenses.create', 'expenses'], ['journal_new.php', 'Accounting entry', 'book-journal-whills', 'journals.create', 'accounting'], ['staff_member.php', 'Staff member', 'user-tie', 'staff.create']]
        : [['add_tenant.php', 'Institution', 'building-columns', 'platform_tenants.create'], ['announcements.php', 'Announcement', 'bullhorn', 'platform_announcements.create']];
    $parents = ['group.php' => 'groups.php', 'group_apply.php' => 'groups.php', 'group_loan.php' => 'groups.php', 'customer.php' => 'customers.php', 'customer_add.php' => 'customers.php', 'customer_import.php' => 'customers.php', 'savings_account.php' => 'savings_accounts.php', 'savings_open.php' => 'savings_accounts.php', 'statement.php' => 'savings_accounts.php', 'receipt.php' => 'savings_transactions.php', 'fixed_deposit.php' => 'fixed_deposits.php', 'deposit_open.php' => 'fixed_deposits.php', 'deposit_receipt.php' => 'fixed_deposits.php', 'deposit_certificate.php' => 'fixed_deposits.php', 'expense.php' => 'expenses.php', 'payment.php' => 'payments.php', 'payment_new.php' => 'payments.php', 'susu_account.php' => 'susu_accounts.php', 'susu_open.php' => 'susu_accounts.php', 'susu_statement.php' => 'susu_accounts.php', 'susu_receipt.php' => 'susu_accounts.php', 'collection_sheet.php' => 'routes.php', 'loan_apply.php' => 'loan_applications.php', 'loan_application.php' => 'loan_applications.php', 'loan.php' => 'loans.php', 'loan_receipt.php' => 'loans.php', 'loan_agreement.php' => 'loans.php', 'loan_statement.php' => 'loans.php', 'journal.php' => 'journals.php', 'journal_new.php' => 'journals.php', 'ledger.php' => 'chart_of_accounts.php', 'cash_transfer.php' => can('cash.transfer') || can('cash.approve') || can('reports_cash.view') ? 'vault.php' : 'till.php', 'cash_count.php' => 'vault.php', 'cash_case.php' => can('cash.transfer') || can('cash.approve') || can('reports_cash.view') ? 'vault.php' : 'till.php', 'bank_statement.php' => 'bank_accounts.php', 'bank_reconcile.php' => 'bank_accounts.php', 'staff_member.php' => 'staff.php', 'add_tenant.php' => 'tenants.php', 'tenant_profile.php' => 'tenants.php', 'invoice.php' => 'billing.php', 'support_view.php' => 'support_access.php'];
    $current = $parents[$here] ?? $here; $icon = static fn(string $n): string => '<i class="fa-solid fa-' . $n . '" aria-hidden="true"></i>';
    $allowed = static fn(array $m): bool => (!isset($m[4]) || in_array($m[4], $a['modules'], true)) && ($m[3] === null || array_filter((array) $m[3], 'can') !== []);
    // Requests of other people that wait in this person's branches. Someone who only asks sees no number.
    $wait = 0; if (KUDIX_IS_TENANT && can('approvals.approve') && (($s = $a['permissions']['approvals.view'] ?? 'own') !== 'own')) { $ids = $a['branch_ids'] ?: [0]; $wait = (int) q("SELECT COUNT(*) FROM approval_requests WHERE tenant_id = ? AND status = 'pending' AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) AND requested_by <> ?" . ($s === 'tenant' ? '' : ' AND branch_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')'), [$a['tenant_id'], $a['id'], ...($s === 'tenant' ? [] : $ids)])->fetchColumn(); }
    if (KUDIX_IS_TENANT && can('approvals.view')) { $wait += count(loans_to_decide((int) $a['tenant_id'])); }
    $badge = static fn(int $n, string $word): string => $n > 0 ? '<b class="k-badge">' . ($n > 99 ? '99+' : $n) . '<span class="visually-hidden"> ' . $word . '</span></b>' : ''; $count = $badge($wait, 'waiting');
    // New messages from the contact form of the public page.
    if (!KUDIX_IS_TENANT && can('platform_tickets.view')) { try { $wait = (int) q("SELECT COUNT(*) FROM contact_messages WHERE status = 'new'")->fetchColumn(); } catch (PDOException $x) { if ($x->getCode() !== '42S02') { throw $x; } } $count = $badge($wait, 'new'); }
    // Changes that institutions asked for and the platform team has not decided yet.
    $asked = !KUDIX_IS_TENANT && can('platform_tenants.view') ? '<span class="k-wait" data-live="asked">' . $badge((int) q("SELECT COUNT(*) FROM institution_changes WHERE status = 'pending'")->fetchColumn(), 'waiting') . '</span>' : '';
    $count = '<span class="k-wait" data-live="waiting">' . $count . '</span>';
    $counted = KUDIX_IS_TENANT ? 'approvals.php' : 'contact_messages.php';
    $item = static fn(array $m, string $class): string => '<li><a class="' . $class . ($gf && $m[0] === 'take_deposit.php' ? ' k-star' : '') . ($m[0] === $current ? ' active" aria-current="page' : '') . '" href="' . $m[0] . '">' . $icon($m[2]) . '<span>' . e($m[1]) . '</span>' . ($m[0] === $counted ? $count : ($m[0] === 'institution_changes.php' ? $asked : '')) . '</a></li>';
    $groups = []; $g = '';
    foreach ($menu as $m) { if ($m[0] === '') { $g = $m[1]; continue; } if (!$allowed($m)) { continue; } $groups[$g][] = $m; }
    $signs = ['Customers' => 'address-book', 'Guaranteed fund' => 'shield-halved', 'Savings' => 'piggy-bank', 'Cash' => 'cash-register', 'Susu' => 'coins', 'Loans' => 'hand-holding-dollar', 'Expenses' => 'file-invoice-dollar', 'Accounts' => 'scale-balanced', 'Accounting' => 'book', 'Reports' => 'chart-column', 'Closing' => 'calendar-check', 'Settings' => 'gear', 'Administration' => 'user-gear', 'Revenue' => 'sack-dollar', 'Support' => 'life-ring', 'More' => 'ellipsis'];
    $bar = '';
    foreach ($groups as $g => $items) {
        if ($g === '' || count($items) === 1) { foreach ($items as $m) { $bar .= $item($m, 'k-nav-link'); } continue; }
        $on = in_array($current, array_column($items, 0), true);
        $bar .= '<li class="dropdown"><button type="button" class="k-nav-link dropdown-toggle' . ($on ? ' active' : '') . '" data-bs-toggle="dropdown" data-bs-display="static" aria-expanded="false">' . $icon($signs[$g] ?? 'folder') . e($g) . ($on ? '<span class="visually-hidden"> (current section)</span>' : '') . (in_array($counted, array_column($items, 0), true) ? str_replace('"waiting"', '"waiting2"', $count) : '') . '</button><ul class="dropdown-menu' . (count($items) > 10 ? ' k-menu-wide' : '') . '">' . implode('', array_map(static fn($m) => $item($m, 'dropdown-item'), $items)) . '</ul></li>';
    }
    $GLOBALS['kudixPages'] = array_filter(array_map(static fn($items) => array_filter($items, $allowed), $GLOBALS['kudixPages']));
    // Beside the live light: the business date. Under it: who is signed in, and the areas of an officer. Anyone without an area sees their role.
    $mine = KUDIX_IS_TENANT ? one("SELECT (SELECT GROUP_CONCAT(x.name ORDER BY x.name SEPARATOR ', ') FROM areas x WHERE x.tenant_id = u.tenant_id AND x.is_active = 1 AND x.cashier_user_id = u.id) AS areas, (SELECT GROUP_CONCAT(DISTINCT r.name ORDER BY r.name SEPARATOR ', ') FROM user_roles y JOIN roles r ON r.tenant_id = y.tenant_id AND r.id = y.role_id AND r.is_active = 1 WHERE y.tenant_id = u.tenant_id AND y.user_id = u.id) AS roles, (SELECT z.business_date FROM tenant_settings z WHERE z.tenant_id = u.tenant_id) AS day FROM users u WHERE u.tenant_id = ? AND u.id = ?", [$a['tenant_id'], $a['id']]) : null; $place = (string) ($mine['areas'] ?? $mine['roles'] ?? '');
    $gold = $gf && (can('savings_transactions.deposit') || can('loans.repay')) ? '<a class="k-new k-new-star d-lg-none" href="take_deposit.php">Deposit</a>' : '';
    $new = array_values(array_filter($new, $allowed)); $name = (string) $a['full_name']; $initials = initials($name); $org = KUDIX_PORTAL !== 'platform' ? $a['tenant_name'] : 'KUDIX platform';
    $seek = array_filter(KUDIX_IS_TENANT ? ['customers.view', 'savings_accounts.view', 'susu_accounts.view', 'loans.view', 'loan_applications.view', 'fixed_deposits.view', 'expenses.view', 'journals.view', 'staff.view'] : ['platform_tenants.view', 'platform_billing.view', 'platform_tickets.view', 'platform_admins.view'], 'can') !== []; $hint = KUDIX_IS_TENANT ? 'Search customers, accounts, loans' : 'Search institutions, invoices, tickets';
    html_head($title, false);
    echo '<body class="k-app ' . (KUDIX_PORTAL === 'platform' ? 'is-platform' : 'is-tenant') . ($here === 'dashboard.php' ? '' : ' k-flat') . '"><a class="visually-hidden-focusable k-skip" href="#content">Skip to content</a><header class="k-head"><div class="k-wrap k-head-top"><button class="k-menu-btn d-lg-none" type="button" data-bs-toggle="offcanvas" data-bs-target="#menu" aria-controls="menu" aria-label="Open menu">' . $icon('bars') . '</button><a class="k-home-link" href="dashboard.php" aria-label="KUDIX Micro Banking, dashboard"><span class="k-plate is-kudix">' . logo_html() . '</span></a>'
        . '<div class="k-org">' . (($own = org_logo()) !== null ? '<span class="k-plate"><img class="k-org-logo" src="' . e($own) . '" alt=""></span>' : '') . '<span class="k-org-name">' . e($org) . '</span></div>'
        . ($seek && $here !== 'search.php' ? '<form class="k-seek" role="search" action="search.php" method="get"><i class="fa-solid fa-magnifying-glass" aria-hidden="true"></i><input type="search" name="q" id="seek" maxlength="100" autocomplete="off" placeholder="' . $hint . '" aria-label="' . $hint . '" aria-controls="seekList"><kbd aria-hidden="true">/</kbd><div class="k-seek-list" id="seekList" role="region" aria-label="Search results" hidden></div></form>' : '')
        . '<div class="k-tools">' . $gold . ($seek ? '<a class="k-seek-link" href="search.php" aria-label="Search">' . $icon('magnifying-glass') . '</a>' : '')
        . (count($new) === 1 ? '<a class="k-new" href="' . $new[0][0] . '" aria-label="New ' . e(lcfirst($new[0][1])) . '">' . $icon('plus') . '<span>' . e($new[0][1]) . '</span></a>' : '')
        . (count($new) > 1 ? '<div class="dropdown"><button type="button" class="k-new dropdown-toggle" data-bs-toggle="dropdown" data-bs-display="static" aria-expanded="false">' . $icon('plus') . '<span>New</span></button><ul class="dropdown-menu dropdown-menu-end">' . implode('', array_map(static fn($m) => '<li><a class="dropdown-item" href="' . $m[0] . '">' . $icon($m[2]) . '<span>' . e($m[1]) . '</span></a></li>', $new)) . '</ul></div>' : '')
        . '<button type="button" class="k-bell k-theme" id="theme" aria-pressed="' . (theme_mark() !== '' ? 'true' : 'false') . '" aria-label="Dark mode" title="Light or dark">' . $icon('moon') . $icon('sun') . '</button>'
        . (KUDIX_IS_TENANT ? '<a class="k-bell" href="notifications.php" data-live="bell" aria-label="Notices' . (($n = (int) q('SELECT COUNT(*) FROM notifications WHERE tenant_id = ? AND user_id = ? AND read_at IS NULL', [$a['tenant_id'], $a['id']])->fetchColumn()) > 0 ? ", $n unread" : '') . '">' . $icon('bell') . ($n > 0 ? '<span aria-hidden="true">' . ($n > 99 ? '99+' : $n) . '</span>' : '') . '</a>' : '')
        . '<div class="dropdown"><button type="button" class="k-me dropdown-toggle" data-bs-toggle="dropdown" data-bs-display="static" aria-expanded="false" aria-label="Your account, ' . e($name) . '"><span class="k-avatar" aria-hidden="true">' . e($initials) . '</span><span class="k-me-name">' . e($name) . '</span></button><div class="dropdown-menu dropdown-menu-end"><p class="k-me-head"><strong>' . e($name) . '</strong><span>' . e($org) . '</span></p><a class="dropdown-item' . ($here === 'security.php' ? ' active" aria-current="page' : '') . '" href="security.php">' . $icon('shield-halved') . '<span>My security</span></a>' . (KUDIX_IS_TENANT ? '<a class="dropdown-item' . ($here === 'guide.php' ? ' active" aria-current="page' : '') . '" href="guide.php">' . $icon('circle-question') . '<span>Find a task</span></a>' : '') . (KUDIX_SLOTS ? '<a class="dropdown-item" href="login.php?other=1" target="_blank" rel="noopener">' . $icon('user-plus') . '<span>Open another account</span></a>' : '') . '<form method="post" action="logout.php">' . csrf_field() . '<button class="dropdown-item" type="submit">' . $icon('right-from-bracket') . '<span>Sign out</span></button></form></div></div></div></div>'
        . '<nav class="k-nav offcanvas-lg offcanvas-start" id="menu" tabindex="-1" aria-label="Main menu"><div class="k-nav-top d-lg-none"><span class="k-plate is-kudix">' . logo_html() . '</span><button type="button" class="btn-close" data-bs-dismiss="offcanvas" data-bs-target="#menu" aria-label="Close menu"></button></div><ul class="k-wrap k-nav-list">' . $bar . '</ul></nav></header><div class="k-body">';
    if (KUDIX_IS_TENANT && $a['tenant_status'] === 'read_only') { echo '<div class="k-banner" role="status">Your institution is in read-only mode. You can view and export records, but not change them.</div>'; }
    if (KUDIX_IS_TENANT && can('settings.view') && ($notice = renewal_notice((int) $a['tenant_id'])) !== null) { echo '<div class="k-banner" role="status">' . e($notice) . ' <a href="subscription.php">View subscription</a></div>'; }
    if (KUDIX_IS_TENANT && one("SELECT id FROM support_access_grants WHERE tenant_id = ? AND status = 'approved' AND expires_at > UTC_TIMESTAMP() LIMIT 1", [$a['tenant_id']]) !== null) { echo '<div class="k-banner" role="status">KUDIX support currently has approved read-only access. An administrator can end it on the Support page.</div>'; }
    echo '<main id="content" class="k-content" data-left="' . (int) $a['seconds_left'] . '" data-idle="' . (int) $a['session_idle_minutes'] * 60 . '"' . ' data-who="' . substr(hash('sha256', KUDIX_PORTAL . ':' . $a['id']), 0, 12) . '" data-name="' . e($name) . '"' . ' data-mark="' . live_mark() . '"' . large_mark() . '>' . letterhead() . '<div class="k-title' . ($customer !== null ? ' is-person' : '') . '">' . ($customer !== null ? '<div class="k-title-who">' . customer_face(...$customer) . '<div>' : '') . '<h1>' . e($title) . '</h1>' . ($lead !== '' ? '<p class="k-lead">' . e($lead) . '</p>' : '') . ($customer !== null ? '</div></div>' : '') . '<div class="k-live k-noprint" data-now="' . time() . '" data-zone="' . e($GLOBALS['kudixTimezone'] ?? 'Africa/Accra') . '" title="This page is connected to the system."><p class="k-live-line"><span class="k-live-now">Live</span>' . (($mine['day'] ?? null) !== null ? '<span class="k-live-day"' . (isset($GLOBALS['kudixClosedDay']) ? ' data-closed>Closed business day ' : '>Business date ') . e((new DateTimeImmutable($GLOBALS['kudixClosedDay'] ?? $mine['day']))->format(date_style())) . '</span>' : '') . '</p>' . ($mine !== null ? '<p>' . e($name) . '</p>' . ($place !== '' ? '<p class="k-live-place" title="' . e($place) . '">' . e($place) . '</p>' : '') : '') . '</div></div>';
    show_flash();
}
function page_end(): void
{
    if (function_exists('excel_send')) { excel_send(); }
    $a = $GLOBALS['kudixAccount'];
    echo '</main><footer class="k-foot"><span>' . e(KUDIX_PORTAL !== 'platform' ? (string) ($a['tenant_name'] ?? '') . ', with KUDIX Micro Banking' : 'KUDIX Micro Banking, platform administration') . '</span><nav aria-label="Help">' . (KUDIX_IS_TENANT ? '<a href="guide.php">Find a task</a>' : '') . '<a href="../index.php">About KUDIX</a><a href="#content" class="k-top">Back to top</a></nav></footer></div><div class="modal fade" id="confirmBox" tabindex="-1" aria-labelledby="confirmTitle" aria-hidden="true"><div class="modal-dialog modal-dialog-centered"><div class="modal-content"><div class="modal-body"><h2 id="confirmTitle" class="h5">Please confirm</h2><p id="confirmText"></p><div class="d-flex justify-content-end gap-2"><button type="button" class="btn btn-outline-secondary" data-bs-dismiss="modal">Cancel</button><button type="button" class="btn btn-danger" id="confirmYes">Continue</button></div></div></div></div></div>' . (security_step_needed($a) === null ? chat_box() : '')
        . '<script src="../assets/vendor/bootstrap/bootstrap.bundle.min.js"></script><script src="' . asset('js/kudix.js') . '"></script></body></html>';
}
// KUDIX:BLOCK LAYOUT END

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

// KUDIX:BLOCK FORMS START
// Form fields, validation, tables, money and CSV helpers.

/**
 * Runs a change in one transaction. A DomainException is a message for the user; nothing is saved.
 * Each read sees the latest saved data once its row is locked. When two changes block each other, one is repeated.
 */
function attempt(callable $work): bool
{
    global $db;
    for ($try = 1; ; $try++) {
        $db->exec('SET TRANSACTION ISOLATION LEVEL READ COMMITTED'); $db->beginTransaction();
        try { $work(); $db->commit(); return true; }
        catch (DomainException $x) { $db->rollBack(); flash('danger', $x->getMessage()); return false; }
        catch (Throwable $x) {
            if ($db->inTransaction()) { $db->rollBack(); } $code = $x instanceof PDOException ? (int) ($x->errorInfo[1] ?? 0) : 0;
            if ($code === 1213 && $try < 3) { usleep(random_int(20000, 90000)); continue; }
            if ($code === 1213 || $code === 1205) { kudix_log('warning', 'Database busy: ' . $x->getMessage()); flash('danger', 'The system was busy and nothing was saved. Please try again.'); return false; }
            throw $x;
        }
    }
}
function need(bool $ok, string $message): void { if (!$ok) { throw new DomainException($message); } }
function is_duplicate(PDOException $x): bool { return ($x->errorInfo[1] ?? 0) === 1062; }

/** Money as an exact decimal string, or null. Accepts thousands commas. */
function parse_money(string $v, int $decimals = 2): ?string
{
    $v = str_replace([',', ' '], '', $v);
    return preg_match('/^\d{1,13}(\.\d{1,' . $decimals . '})?$/', $v) ? bcadd($v, '0', 4) : null;
}
function money(mixed $v, string $currency = ''): string
{
    $v = bcadd((string) ($v ?? '0'), '0', 2); $neg = str_starts_with($v, '-'); [$w, $d] = explode('.', ltrim($v, '-'));
    return ($currency !== '' ? $currency . ' ' : '') . ($neg ? '-' : '') . strrev(implode(',', str_split(strrev($w), 3))) . '.' . $d;
}
function parse_date(string $v): ?string { $d = DateTimeImmutable::createFromFormat('!Y-m-d', $v); return $d !== false && $d->format('Y-m-d') === $v ? $v : null; }
function show_date(?string $d): string { return $d === null || $d === '' ? '-' : (new DateTimeImmutable($d))->format(date_style()); }
/** Ghana numbers become +233XXXXXXXXX. Other countries need the international form. */
function parse_phone(string $v, string $country = 'GH'): ?string
{
    $v = preg_replace('/[\s().-]/', '', $v);
    if ($country === 'GH' && preg_match('/^(?:\+?233|0)([2-9]\d{8})$/', $v, $m)) { return '+233' . $m[1]; }
    return $country !== 'GH' && preg_match('/^\+[1-9]\d{7,14}$/', $v) ? $v : null;
}

function field(string $name, string $label, mixed $value = '', string $type = 'text', array $attr = [], string $help = ''): string
{
    $id = 'f_' . preg_replace('/\W/', '_', $name) . (isset($attr['suffix']) ? '_' . $attr['suffix'] : ''); unset($attr['suffix']); $x = '';
    foreach ($attr as $k => $v) { if ($v === true) { $x .= ' ' . $k; } elseif ($v !== false && $v !== null) { $x .= ' ' . $k . '="' . e($v) . '"'; } }
    if ($help !== '') { $x .= ' aria-describedby="' . $id . '_help"'; }
    $control = $type === 'textarea' ? "<textarea class=\"form-control\" id=\"$id\" name=\"" . e($name) . "\"$x>" . e($value) . '</textarea>' : "<input class=\"form-control\" type=\"$type\" id=\"$id\" name=\"" . e($name) . '" value="' . e($value) . "\"$x>";
    return "<div class=\"k-field\"><label class=\"form-label\" for=\"$id\">" . e($label) . '</label>' . $control . ($help !== '' ? "<div class=\"form-text\" id=\"{$id}_help\">" . e($help) . '</div>' : '') . '</div>';
}
function choice(string $name, string $label, array $options, mixed $value = '', array $attr = [], string $help = ''): string
{
    $id = 'f_' . preg_replace('/\W/', '_', $name) . (isset($attr['suffix']) ? '_' . $attr['suffix'] : ''); $o = '';
    $one = static fn(int|string $k, mixed $v): string => '<option value="' . e($k) . '"' . ((string) $k === (string) $value ? ' selected' : '') . '>' . e($v) . '</option>';
    foreach ($options as $k => $v) { $o .= is_array($v) ? '<optgroup label="' . e($k) . '">' . implode('', array_map($one, array_keys($v), $v)) . '</optgroup>' : $one($k, $v); } // a list inside the list is a group with a heading
    return "<div class=\"k-field\"><label class=\"form-label\" for=\"$id\">" . e($label) . "</label><select class=\"form-select\" id=\"$id\" name=\"" . e($name) . '"' . (!empty($attr['required']) ? ' required' : '') . ">$o</select>" . ($help !== '' ? '<div class="form-text">' . e($help) . '</div>' : '') . '</div>';
}
/** Only the end of a bank account number is shown outside the page of the account itself. */
function mask_account(?string $n): string { $n = (string) $n; return mb_strlen($n) > 4 ? '•••• ' . mb_substr($n, -4) : $n; }
function badge(string $status): string
{
    $good = ['active', 'paid', 'resolved', 'published', 'approved', 'success', 'posted', 'executed', 'verified', 'held', 'disbursed', 'applied']; $warn = ['trial', 'grace', 'pending', 'invited', 'issued', 'part_paid', 'open', 'in_progress', 'waiting', 'requested', 'read_only', 'draft', 'submitted', 'pending_close', 'dormant', 'incomplete', 'due', 'initiated', 'in_review', 'pending_disbursement']; $bad = ['suspended', 'overdue', 'expired', 'locked', 'denied', 'failed', 'rejected', 'reversed', 'frozen', 'missed', 'in_arrears', 'written_off'];
    return '<span class="k-status ' . (in_array($status, $good, true) ? 'is-good' : (in_array($status, $bad, true) ? 'is-bad' : (in_array($status, $warn, true) ? 'is-warn' : ''))) . '">' . e(ucfirst(str_replace('_', ' ', $status))) . '</span>';
}
/** Returns [page number, SQL limit text]. */
function paging(int $total, int $per = 25): array { if (defined('KUDIX_EXCEL')) { $GLOBALS['kudixExcelAll'] = max($total, $GLOBALS['kudixExcelAll'] ?? 0); return [1, 1, ' LIMIT 5000']; } $pages = max(1, (int) ceil($total / $per)); $p = min($pages, max(1, (int) input('page', 8, $_GET))); return [$p, $pages, " LIMIT $per OFFSET " . ($p - 1) * $per]; }
function pager(int $page, int $pages, array $filters): string
{
    if ($pages < 2) { return ''; }
    $u = static fn(int $n) => e('?' . http_build_query(['page' => $n] + array_filter($filters, static fn($v) => $v !== '')));
    return '<nav class="k-pages" aria-label="Pages">' . ($page > 1 ? '<a class="btn btn-sm btn-outline-secondary" href="' . $u($page - 1) . '">Previous</a>' : '') . "<span>Page $page of $pages</span>" . ($page < $pages ? '<a class="btn btn-sm btn-outline-secondary" href="' . $u($page + 1) . '">Next</a>' : '') . '</nav>';
}
/** Sends a CSV with title and filters. Cells that look like formulas are neutralised. */
function send_csv(string $file, array $about, array $head, iterable $rows): never
{
    while (ob_get_level() > 0) { ob_end_clean(); }
    header('Content-Type: text/csv; charset=UTF-8'); header('Content-Disposition: attachment; filename="' . $file . '-' . gmdate('Ymd-His') . '.csv"');
    $out = fopen('php://output', 'w'); fwrite($out, "\xEF\xBB\xBF");
    $line = static fn(array $r) => fputcsv($out, array_map(static fn($v) => preg_match('/^[=+\-@\t\r]/', (string) $v) && !is_numeric($v) ? "'" . $v : (string) $v, array_values($r)), ',', '"', '');
    $line($about); $line($head); foreach ($rows as $r) { $line($r); }
    fclose($out); exit;
}
/** A reversed entry and its correction are shown nowhere. Whoever opens an old receipt or link only learns that it no longer counts. */
function hide_reversed(array $row): void
{
    if (($row['status'] ?? '') === 'reversed' || ($row['reversal_of_id'] ?? null) !== null) { kudix_stop(404, 'This entry was reversed', 'It no longer counts, so it is not shown any more. The audit log keeps who reversed it, when and why.'); }
}
/** A complete form for one action. $confirm asks before it is sent. */
function post_form(string $do, string $body, string $button, string $confirm = '', string $class = 'btn-primary', bool $files = false): string
{
    return '<form method="post"' . ($files ? ' enctype="multipart/form-data"' : '') . ($confirm !== '' ? ' data-confirm="' . e($confirm) . '" data-confirm-label="' . e($button) . '"' : '') . '>' . csrf_field() . '<input type="hidden" name="do" value="' . e($do) . '">' . $body . '<button class="btn ' . $class . '">' . e($button) . '</button></form>';
}
function check_box(string $name, string $label, bool $on = false, string $value = '1', bool $off = false): string { return '<label class="form-check k-field"><input class="form-check-input" type="checkbox" name="' . e($name) . '" value="' . e($value) . '"' . ($on ? ' checked' : '') . ($off ? ' disabled' : '') . '><span class="form-check-label">' . e($label) . '</span></label>'; }
// KUDIX:BLOCK FORMS END

// KUDIX:BLOCK TEAM START
// Who may manage branches, staff and roles, and which records each person may see.
//
//  * Nobody changes their own roles, branches or account status, or a role they hold.
//  * Control permissions (the modules below) can be given only by someone who holds them. Other
//    permissions can be given by an administrator who does not hold them, so an administrator
//    can appoint a teller without being able to post transactions.
//  * Someone limited to certain branches manages only staff who work entirely in those branches.
//  * At least one active person must always be able to manage settings, staff and roles.
//  * Every change locks the tenant row first, so two administrators cannot conflict.

const CONTROL_MODULES = ['settings', 'branches', 'staff', 'roles', 'audit', 'support_access', 'integrations'];
const ID_TYPES = ['ghana_card' => 'Ghana Card', 'passport' => 'Passport', 'voter_id' => 'Voter ID', 'driver_licence' => 'Driver\'s licence', 'other' => 'Other'];
const DATA_SCOPES = ['own' => 'Own records', 'branch' => 'Assigned branches', 'tenant' => 'Whole institution'];

function my_branches(): array { return array_map('intval', $GLOBALS['kudixAccount']['branch_ids']); }
/** SQL condition and values that keep a branch column inside the person's scope. */
function branch_filter(string $scope, string $column): array
{
    if ($scope === 'tenant') { return ['1 = 1', []]; }
    $ids = my_branches() ?: [0];
    return ["$column IN (" . implode(',', array_fill(0, count($ids), '?')) . ')', $ids];
}
/** SQL condition for customers inside a person's scope. */
function customer_filter(string $scope, string $c = 'c'): array { $me = (int) $GLOBALS['kudixAccount']['id']; return $scope === 'own' ? ["($c.assigned_officer_id = ? OR $c.created_by = ?)", [$me, $me]] : branch_filter($scope, "$c.branch_id"); }
/** Address of a customer's page, or '' when the signed-in person may not open it. */
function customer_url(int|string|null $id, string $more = ''): string
{
    static $ok = []; $id = (int) $id; $scope = $GLOBALS['kudixAccount']['permissions']['customers.view'] ?? ''; if ($id < 1 || $scope === '') { return ''; }
    if ($scope !== 'tenant' && !isset($ok[$id])) { [$w, $p] = customer_filter($scope); $ok[$id] = one("SELECT c.id FROM customers c WHERE c.tenant_id = ? AND c.id = ? AND $w", [$GLOBALS['kudixAccount']['tenant_id'], $id, ...$p]) !== null; }
    return $scope === 'tenant' || $ok[$id] ? "customer.php?id=$id$more" : '';
}
/** SQL condition for savings accounts (a) with customers (c) inside a person's scope. */
function account_filter(string $scope): array { $me = (int) $GLOBALS['kudixAccount']['id']; return $scope === 'own' ? ['(a.opened_by = ? OR c.assigned_officer_id = ?)', [$me, $me]] : branch_filter($scope, 'a.branch_id'); }
/** Keeps a list of savings accounts to guaranteed funds for someone who works only with those. */
function gf_filter(string $a = 'a'): string { return gf_only() ? "$a.savings_product_id IN (SELECT z.id FROM savings_products z WHERE z.is_guarantee_fund = 1)" : '1 = 1'; }
function loan_filter(string $scope): array { return $scope === 'own' ? ['l.officer_user_id = ?', [(int) $GLOBALS['kudixAccount']['id']]] : branch_filter($scope, 'l.branch_id'); }
function application_filter(string $scope): array { $me = (int) $GLOBALS['kudixAccount']['id']; return $scope === 'own' ? ['(a.assigned_officer_id = ? OR a.created_by = ?)', [$me, $me]] : branch_filter($scope, 'a.branch_id'); }
/** SQL condition for susu accounts (a) inside a person's scope. Own records are accounts they opened or collect from now. */
function susu_filter(string $scope): array
{
    $me = (int) $GLOBALS['kudixAccount']['id'];
    return $scope === 'own' ? ['(a.opened_by = ? OR a.route_id IN (SELECT z.route_id FROM collector_assignments z WHERE z.tenant_id = a.tenant_id AND z.collector_user_id = ? AND z.assigned_to IS NULL))', [$me, $me]] : branch_filter($scope, 'a.branch_id');
}
/** Roles of this institution that hold a permission and are given to someone, in words. */
function who_can(string $permission): string
{
    $r = q("SELECT DISTINCT r.name FROM roles r JOIN role_permissions x ON x.tenant_id = r.tenant_id AND x.role_id = r.id JOIN permissions p ON p.id = x.permission_id AND p.code = ? JOIN user_roles ur ON ur.tenant_id = r.tenant_id AND ur.role_id = r.id JOIN users u ON u.tenant_id = ur.tenant_id AND u.id = ur.user_id AND u.status = 'active' WHERE r.tenant_id = ? AND r.is_active = 1 ORDER BY r.name LIMIT 5", [$permission, $GLOBALS['kudixAccount']['tenant_id']])->fetchAll(PDO::FETCH_COLUMN);
    $last = array_pop($r); return $last === null ? '' : ($r === [] ? $last : implode(', ', $r) . ' or ' . $last);
}
/** Tells someone without a permission who can do the work, so that nothing seems to be missing. */
function ask_note(string $permission, string $work): string
{
    if (can($permission)) { return ''; } $who = who_can($permission);
    return '<p class="form-text k-ask"><i class="fa-solid fa-circle-info" aria-hidden="true"></i> ' . e($who !== '' ? "Your role cannot $work. Ask someone with the role $who." : "Nobody can $work yet. An administrator gives that right under Roles.") . '</p>';
}
function control_codes(array $codes): array { return array_filter($codes, static fn($c) => in_array(strtok($c, '.'), CONTROL_MODULES, true)); }
/** True when every control permission in the list is also held by the signed-in person. */
function may_grant(array $codes): bool { return array_diff(control_codes($codes), array_keys($GLOBALS['kudixAccount']['permissions'])) === []; }
function role_codes(int $tenantId, int $roleId): array { return q('SELECT p.code FROM role_permissions x JOIN permissions p ON p.id = x.permission_id WHERE x.tenant_id = ? AND x.role_id = ?', [$tenantId, $roleId])->fetchAll(PDO::FETCH_COLUMN); }
function staff_branches(int $tenantId, int $userId): array { return array_map('intval', q('SELECT branch_id FROM user_branches WHERE tenant_id = ? AND user_id = ?', [$tenantId, $userId])->fetchAll(PDO::FETCH_COLUMN)); }
/** The picture of a staff member. Small ones are round and stand beside a name. */
function staff_photo(array $u, bool $small = false): string
{
    $url = $u['photo_path'] === null ? null : 'download.php?type=staff_photo&amp;id=' . (int) $u['id'] . '&amp;v=' . substr(md5($u['photo_path']), 0, 8);
    if ($small) { return '<span class="k-face is-f' . crc32((string) $u['full_name']) % 5 . '" aria-hidden="true">' . e(initials((string) $u['full_name'])) . ($url !== null ? '<img src="' . $url . '&amp;size=s" alt="" width="36" height="36" loading="lazy" decoding="async">' : '') . '</span>'; }
    return $url !== null ? '<img class="k-photo" src="' . $url . '" alt="Picture of ' . e($u['full_name']) . '">' : '<div class="k-photo k-photo-none" aria-hidden="true"><i class="fa-solid fa-user"></i></div>';
}
/** Finds a staff member the signed-in person may see. Others are reported as not found. */
function find_staff(int $tenantId, int $id, string $scope): ?array
{
    $u = one('SELECT * FROM users WHERE tenant_id = ? AND id = ?', [$tenantId, $id]);
    if ($u === null || $scope === 'tenant') { return $u; }
    if ($scope === 'own') { return $id === (int) $GLOBALS['kudixAccount']['id'] ? $u : null; }
    return array_intersect(staff_branches($tenantId, $id), my_branches()) !== [] ? $u : null;
}
/** Explains why this person's account cannot be managed, or returns null. */
function staff_block(array $u, string $scope): ?string
{
    $t = (int) $u['tenant_id']; $id = (int) $u['id'];
    if ($id === (int) $GLOBALS['kudixAccount']['id']) { return 'You cannot change your own access. Ask another administrator.'; }
    $held = q('SELECT DISTINCT p.code FROM user_roles ur JOIN role_permissions x ON x.tenant_id = ur.tenant_id AND x.role_id = ur.role_id JOIN permissions p ON p.id = x.permission_id WHERE ur.tenant_id = ? AND ur.user_id = ?', [$t, $id])->fetchAll(PDO::FETCH_COLUMN);
    if (!may_grant($held)) { return 'This person has more control than you, so you cannot change their account.'; }
    if ($scope === 'tenant') { return null; }
    $wide = one("SELECT id FROM user_roles WHERE tenant_id = ? AND user_id = ? AND data_scope = 'tenant' LIMIT 1", [$t, $id]) !== null;
    return $scope !== 'branch' || $wide || array_diff(staff_branches($t, $id), my_branches()) !== [] ? 'This person works outside your branches, so you cannot change their account.' : null;
}
/** Call after any change that could remove an administrator. */
function need_administrator(int $tenantId): void
{
    $n = (int) q("SELECT COUNT(*) FROM (SELECT u.id FROM users u JOIN user_roles ur ON ur.tenant_id = u.tenant_id AND ur.user_id = u.id AND ur.data_scope = 'tenant' AND ur.valid_to IS NULL AND (ur.valid_from IS NULL OR ur.valid_from <= UTC_DATE())
        JOIN roles r ON r.tenant_id = ur.tenant_id AND r.id = ur.role_id AND r.is_active = 1 JOIN role_permissions x ON x.tenant_id = r.tenant_id AND x.role_id = r.id JOIN permissions p ON p.id = x.permission_id
        WHERE u.tenant_id = ? AND u.status = 'active' AND p.code IN ('settings.edit','staff.edit','roles.edit','roles.assign') GROUP BY u.id HAVING COUNT(DISTINCT p.code) = 4) a", [$tenantId])->fetchColumn();
    need($n > 0, 'Your institution needs at least one active administrator who can manage settings, staff and roles.');
}
/** Staff who take loan applications, do not approve them, and may work in this branch: the officers. */
function officers(int $t, ?int $branch = null): array
{
    return array_column(q("SELECT DISTINCT u.id, u.full_name FROM users u JOIN user_roles ur ON ur.tenant_id = u.tenant_id AND ur.user_id = u.id AND (ur.valid_from IS NULL OR ur.valid_from <= UTC_DATE()) AND (ur.valid_to IS NULL OR ur.valid_to >= UTC_DATE()) JOIN roles r ON r.tenant_id = ur.tenant_id AND r.id = ur.role_id AND r.is_active = 1 JOIN role_permissions x ON x.tenant_id = r.tenant_id AND x.role_id = r.id JOIN permissions p ON p.id = x.permission_id AND p.code = 'loan_applications.create'
        WHERE u.tenant_id = ? AND u.status IN ('active','invited','locked') AND NOT EXISTS (SELECT 1 FROM user_roles z JOIN roles o ON o.tenant_id = z.tenant_id AND o.id = z.role_id AND o.is_active = 1 JOIN role_permissions y ON y.tenant_id = z.tenant_id AND y.role_id = z.role_id JOIN permissions v ON v.id = y.permission_id AND v.code = 'loan_applications.approve' WHERE z.tenant_id = u.tenant_id AND z.user_id = u.id) AND (? IS NULL OR ur.data_scope = 'tenant' OR EXISTS (SELECT 1 FROM user_branches b WHERE b.tenant_id = u.tenant_id AND b.user_id = u.id AND b.branch_id = ?)) ORDER BY u.full_name", [$t, $branch, $branch])->fetchAll(), 'full_name', 'id');
}
/** Areas in use, with their branch and officer. */
function areas(int $t): array { return array_column(q("SELECT a.*, b.name AS branch, u.full_name AS cashier FROM areas a JOIN branches b ON b.tenant_id = a.tenant_id AND b.id = a.branch_id AND b.status = 'active' LEFT JOIN users u ON u.tenant_id = a.tenant_id AND u.id = a.cashier_user_id AND u.status IN ('active','invited','locked') WHERE a.tenant_id = ? AND a.is_active = 1 ORDER BY a.name", [$t])->fetchAll(), null, 'id'); }
/** Every officer with the areas where they work, for a list to choose from. */
function officer_names(array $officers): array
{
    $at = []; foreach (q('SELECT name, cashier_user_id FROM areas WHERE tenant_id = ? AND is_active = 1 AND cashier_user_id IS NOT NULL ORDER BY name', [(int) $GLOBALS['kudixAccount']['tenant_id']]) as $a) { $at[(int) $a['cashier_user_id']][] = $a['name']; }
    foreach ($officers as $id => &$n) { $n .= ' (' . (isset($at[$id]) ? implode(', ', $at[$id]) : 'no area yet') . ')'; } unset($n); return $officers;
}
/** Every officer to choose from in a list, also one without a loan yet. Somebody else who already stands in the records, or an officer who left, follows after them. $ids is a query for those user IDs. */
function officer_choices(int $t, string $ids, array $p): array
{
    $all = officers($t); foreach (q("SELECT u.id, u.full_name FROM users u WHERE u.tenant_id = ? AND u.id IN ($ids) ORDER BY u.full_name", [$t, ...$p]) as $u) { $all[(int) $u['id']] ??= $u['full_name']; } return $all;
}
// KUDIX:BLOCK TEAM END

// KUDIX:BLOCK NOTIFY START
// Notices inside KUDIX for staff, and birthday wishes. By the owner's rule a customer gets a message on their birthday and at no other time.
//
//  * A message is written in the same transaction as the event, so it exists only when the event was saved. A job sends it afterwards.
//  * Nothing is written unless the Super Admin switched SMS (or the mail server) on, the institution has not switched the message off, and the customer agreed to that channel.
//  * The dedupe key makes a repeated event queue its message once.

// Event => [name, what the text may contain, starting text]. Every text may also use {name}, {institution} and {date}.
const MESSAGE_EVENTS = [
    'customer.birthday' => ['Birthday wish', [], 'Dear {name}, happy birthday! We wish you good health and joy in the year ahead. {institution}'],
    'staff.birthday' => ['Birthday wish to staff', [], 'Dear {name}, happy birthday! Thank you for your work. We wish you good health and joy in the year ahead. {institution}'],
];

/** Fills in {words}. Unknown ones are left as they are, so a mistake is easy to see. */
function fill_text(string $text, array $vars): string { $r = []; foreach ($vars as $k => $v) { $r['{' . $k . '}'] = (string) $v; } return strtr($text, $r); }
/** Whether the customer's latest answer allows this channel. */
function agreed_to(int $t, int $customer, string $channel): bool { return (int) q('SELECT granted FROM customer_consents WHERE tenant_id = ? AND customer_id = ? AND consent_type = ? ORDER BY id DESC LIMIT 1', [$t, $customer, $channel])->fetchColumn() === 1; }
/**
 * Queues a message for a customer, on each channel that is switched on and agreed to. Only events of MESSAGE_EVENTS go out, so for a customer that is the birthday wish.
 * Pages still report other events here. They end at the first line, and nothing is written or sent.
 */
function tell_customer(int $t, string $event, int $customer, array|callable $vars, string $key, ?string $phone = null): void
{
    if (!isset(MESSAGE_EVENTS[$event])) { return; }
    static $on = []; $at = "$t:$event"; if (!isset($on[$at])) { $on[$at] = []; foreach (message_ways() as $way) { $m = message_text($t, $event, $way); if ($m !== null) { $on[$at][] = $m + ['channel' => $way]; } } }
    if ($on[$at] === []) { return; }
    $c = one('SELECT c.display_name, c.phone, c.email, t.name AS institution, s.business_date FROM customers c JOIN tenants t ON t.id = c.tenant_id JOIN tenant_settings s ON s.tenant_id = c.tenant_id WHERE c.tenant_id = ? AND c.id = ?', [$t, $customer]); if ($c === null) { return; }
    $fill = static function () use (&$vars, $c): array { return ($vars = is_callable($vars) ? $vars() : $vars) + ['name' => $c['display_name'], 'institution' => $c['institution'], 'date' => (new DateTimeImmutable($c['business_date']))->format(date_style())]; };
    foreach ($on[$at] as $m) {
        $to = $phone !== null ? ($m['channel'] === 'sms' ? $phone : '') : (string) $c[$m['channel'] === 'sms' ? 'phone' : 'email']; if ($to === '' || !agreed_to($t, $customer, $m['channel'])) { continue; }
        $all = $fill();
        queue_message($t, $m['channel'], $to, $m['subject'] === null ? null : fill_text($m['subject'], $all), fill_text($m['body'], $all), ['template' => $m['id'], 'customer' => $customer, 'key' => $event . ':' . $m['channel'] . ':' . $key]);
    }
}
/** Tells customers that a receipt was taken back. $who: [customer, amount with currency, account or loan number] for each of them. */
function tell_cancelled(int $t, string $receipt, string $by, array $who): void { foreach ($who as [$customer, $amount, $account]) { tell_customer($t, 'receipt.cancelled', (int) $customer, ['amount' => $amount, 'receipt' => $receipt, 'account' => $account], "$by:$customer"); } }
/** Ways a message can leave KUDIX now. The Super Admin sets both up once for all institutions. */
function message_ways(): array
{
    static $w = null; if ($w === null) { $s = q("SELECT setting_key, setting_value FROM platform_settings WHERE setting_key IN ('sms_on','mail_server')")->fetchAll(PDO::FETCH_KEY_PAIR); $w = [...(($s['sms_on'] ?? '') === '1' ? ['sms'] : []), ...(!empty($GLOBALS['config']['mail']['host']) || ($s['mail_server'] ?? '') !== '' ? ['email'] : [])]; } return $w;
}
/** What an institution sends for an event, or null when it is switched off. An SMS goes out with the usual wording until the institution changes it. An email must be switched on first. */
function message_text(int $t, string $event, string $way): ?array
{
    $m = one("SELECT id, subject, body, is_active FROM message_templates WHERE tenant_id = ? AND event_code = ? AND channel = ? AND locale = 'en'", [$t, $event, $way]);
    if ($m === null) { return $way === 'sms' ? ['id' => null, 'subject' => null, 'body' => MESSAGE_EVENTS[$event][2]] : null; } return $m['is_active'] ? $m : null;
}
/** Whether SMS can be sent, and whether the institution also wants the notices at the bell sent by SMS. Null while SMS is off. */
function sms_route(int $t): ?array
{
    static $r = []; if (!array_key_exists($t, $r)) { $r[$t] = !in_array('sms', message_ways(), true) ? null : ['staff' => (int) q("SELECT is_active FROM message_templates WHERE tenant_id = ? AND event_code = 'staff.notice' AND channel = 'sms' AND locale = 'en'", [$t])->fetchColumn() === 1]; } return $r[$t];
}
/** Writes one message to the queue. $o: integration, template, customer, user, key. Returns false when the same message was queued before. */
function queue_message(int $t, string $channel, string $to, ?string $subject, string $body, array $o): bool
{
    return q("INSERT INTO message_logs (tenant_id, integration_id, template_id, customer_id, user_id, channel, recipient, subject, body, status, next_attempt_at, dedupe_key) VALUES (?,?,?,?,?,?,?,?,?, 'queued', UTC_TIMESTAMP(), ?) ON DUPLICATE KEY UPDATE id = id", [$t, $o['integration'] ?? null, $o['template'] ?? null, $o['customer'] ?? null, $o['user'] ?? null, $channel, $to, $subject === null ? null : mb_substr($subject, 0, 190), mb_substr($body, 0, 4000), isset($o['key']) ? substr($o['key'], 0, 120) : null])->rowCount() === 1;
}
/** A notice for one staff member, shown at the bell. It also goes to their phone when the institution chose that under SMS. */
function notify_user(int $t, int $user, string $title, string $body, ?string $link = null): void
{
    q('INSERT INTO notifications (tenant_id, user_id, title, body, link) VALUES (?,?,?,?,?)', [$t, $user, mb_substr($title, 0, 190), mb_substr($body, 0, 500), $link]); $sms = sms_route($t); if ($sms === null || !$sms['staff']) { return; }
    $u = one("SELECT u.phone, n.name FROM users u JOIN tenants n ON n.id = u.tenant_id WHERE u.tenant_id = ? AND u.id = ? AND u.status = 'active'", [$t, $user]); if ((string) ($u['phone'] ?? '') !== '') { queue_message($t, 'sms', $u['phone'], null, mb_substr($u['name'] . ': ' . $title . '. ' . $body, 0, 300), ['user' => $user]); }
}
/** A notice for everyone who holds all these permissions for the branch, except one person. No branch means whole-institution reach only. */
function notify_holders(int $t, array $permissions, ?int $branch, string $title, string $body, ?string $link = null, ?int $except = null): void
{
    foreach (holders($t, $permissions, $branch) as $u) { if ($u !== $except) { notify_user($t, $u, $title, $body, $link); } }
}
/** Active staff who hold every one of these permissions for a branch. */
function holders(int $t, array $permissions, ?int $branch): array
{
    $in = implode(',', array_fill(0, count($permissions), '?'));
    return array_map('intval', q("SELECT z.id FROM (SELECT u.id, p.code FROM users u JOIN user_roles r ON r.tenant_id = u.tenant_id AND r.user_id = u.id AND (r.valid_from IS NULL OR r.valid_from <= UTC_DATE()) AND (r.valid_to IS NULL OR r.valid_to >= UTC_DATE()) JOIN roles o ON o.tenant_id = r.tenant_id AND o.id = r.role_id AND o.is_active = 1 JOIN role_permissions x ON x.tenant_id = r.tenant_id AND x.role_id = r.role_id JOIN permissions p ON p.id = x.permission_id AND p.code IN ($in)
        WHERE u.tenant_id = ? AND u.status = 'active' AND (r.data_scope = 'tenant' OR (r.data_scope = 'branch' AND EXISTS (SELECT 1 FROM user_branches b WHERE b.tenant_id = u.tenant_id AND b.user_id = u.id AND b.branch_id = ?))) GROUP BY u.id, p.code) z GROUP BY z.id HAVING COUNT(*) = ? ORDER BY z.id LIMIT 60", [...$permissions, $t, $branch ?? 0, count($permissions)])->fetchAll(PDO::FETCH_COLUMN));
}
// KUDIX:BLOCK NOTIFY END

// KUDIX:BLOCK POSTING START
// Double-entry posting. Every change to a cash or customer balance goes through this block, inside attempt().
//
//  * Lock order: business day, till or vault or collector's cash, susu account, savings accounts and then loans by ascending ID, number series.
//  * A journal is written first and must balance, overall and in each branch, or nothing is saved.
//    When two branches are involved, clearing lines are added so that each one balances.
//  * Posted records never change. A mistake is corrected by a linked reversal.
//  * once() makes a repeated form return its first result instead of posting twice.

/** Business date and money rules. The shared lock keeps the day-end close and open postings apart. */
function business_day(int $t): array
{
    $d = one('SELECT business_date, currency, currency_decimals, timezone, allow_interbranch, allow_self_approval, self_approval_max, require_kyc_approval FROM tenant_settings WHERE tenant_id = ? LOCK IN SHARE MODE', [$t]);
    $d['calendar_date'] = (new DateTimeImmutable('now', new DateTimeZone($d['timezone'])))->format('Y-m-d');
    return $d;
}
// Rules an institution sets itself under Rules. Each change keeps the date it starts on, so an earlier day keeps its earlier rule.
// Key => [group, name, kind, value when nothing is set, explanation]
const POLICIES = [
    'loan.payout_by_applicant' => ['Loan payout', 'Who entered the application may pay out the loan', 'yesno', '1', 'Only after someone else has approved it. When this is off, a third person must pay it out: another accountant or General Manager.'],
    'calendar.holidays' => ['Public holidays', 'Public holidays', 'dates', '', 'One date on each line, as 2027-03-06. New loan schedules avoid these days when the loan product moves instalments off weekends.'],
    'cash.case_stop' => ['Cash control', 'Stop a till while an unresolved difference is above', 'money', '', 'The officer can then take or pay no cash until management has decided about the difference. Leave it empty and no till is ever stopped.'],
    'cash.vault_count' => ['Cash control', 'Every vault must be counted before the day closes', 'yesno', '0', 'By note and coin, under Vault, on each business day. A vault that holds nothing needs no count.'],
    'amount.warn' => ['Large amounts', 'Warn when one amount is above', 'money', '10000', 'KUDIX then shows the amount in figures and in words, and asks again before it is saved. Nothing is blocked. Leave it empty and there is no warning.'],
    'loan.agreement' => ['Loan agreement', 'Your terms on the loan agreement', 'text', '', 'Printed under the figures of every loan agreement. Use the wording approved by your lawyer.'],
];
/** The value of a rule on a date. */
function policy(int $t, string $key, string $date): string
{
    $v = q('SELECT param_value FROM tenant_parameters WHERE tenant_id = ? AND param_key = ? AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) ORDER BY effective_from DESC LIMIT 1', [$t, $key, $date, $date])->fetchColumn(); return $v === false ? POLICIES[$key][3] : (string) $v;
}
/** Public holidays from a date on. */
function holidays(int $t, string $from): array { return array_values(array_filter(preg_split('/\s+/', policy($t, 'calendar.holidays', '9999-12-31')), static fn($d) => $d !== '' && $d >= $from)); }

const BRANCH_LIMITS = ['deposit' => 'Largest cash deposit', 'withdrawal' => 'Largest cash withdrawal', 'transfer' => 'Largest transfer between accounts', 'loan' => 'Largest loan paid out'];
/** Stops an amount above the branch's own limit. No approval can pass it. */
function branch_limit(int $t, int $branch, string $kind, string $amount, string $currency): void
{
    $b = one('SELECT name, settings FROM branches WHERE tenant_id = ? AND id = ?', [$t, $branch]); $max = json_decode((string) ($b['settings'] ?? ''), true)['limits'][$kind] ?? null;
    need($max === null || bccomp($amount, (string) $max, 4) <= 0, BRANCH_LIMITS[$kind] . ' at ' . ($b['name'] ?? 'this branch') . ' is ' . money($max, $currency) . '.');
}
/** Rounds half up, away from zero, to the currency's decimal places. */
function money_round(string $v, int $decimals): string
{
    $half = '0.' . str_repeat('0', $decimals) . '5';
    return bcadd(bccomp($v, '0', 12) < 0 ? bcsub($v, $half, $decimals) : bcadd($v, $half, $decimals), '0', 4);
}
/** Next number in one of the institution's series. The row stays locked until the transaction ends. */
function tenant_number(int $t, string $key, string $prefix, int $pad = 6): string
{
    $next = static fn(): bool => q('UPDATE number_sequences SET next_value = LAST_INSERT_ID(next_value) + 1 WHERE tenant_id = ? AND sequence_key = ?', [$t, $key])->rowCount() === 1;
    if (!$next()) { q('INSERT IGNORE INTO number_sequences (tenant_id, sequence_key, prefix, pad_length, next_value) VALUES (?,?,?,?,1)', [$t, $key, $prefix, $pad]); $next(); }
    return $prefix . str_pad((string) q('SELECT LAST_INSERT_ID()')->fetchColumn(), $pad, '0', STR_PAD_LEFT);
}
/** The ledger account mapped to an event. The most specific mapping wins: product, then branch, then general. The product is of the kind that the key names. */
function gl_account(int $t, string $key, string $date, ?int $branch = null, ?int $product = null): int
{
    $of = ['savings' => null, 'susu' => null, 'loan' => null, 'fixed_deposit' => null]; $kind = strtok($key, '.'); if (array_key_exists($kind, $of)) { $of[$kind] = $product; }
    $id = q('SELECT m.gl_account_id FROM gl_mappings m JOIN gl_mapping_keys k ON k.id = m.mapping_key_id WHERE m.tenant_id = ? AND k.mapping_key = ? AND m.effective_from <= ? AND (m.effective_to IS NULL OR m.effective_to >= ?)
        AND (m.branch_id IS NULL OR m.branch_id = ?) AND (m.savings_product_id IS NULL OR m.savings_product_id = ?) AND (m.susu_product_id IS NULL OR m.susu_product_id = ?) AND (m.loan_product_id IS NULL OR m.loan_product_id = ?) AND (m.fixed_deposit_product_id IS NULL OR m.fixed_deposit_product_id = ?)
        ORDER BY (COALESCE(m.savings_product_id, m.susu_product_id, m.loan_product_id, m.fixed_deposit_product_id) IS NOT NULL) DESC, (m.branch_id IS NOT NULL) DESC, m.effective_from DESC LIMIT 1', [$t, $key, $date, $date, $branch, ...array_values($of)])->fetchColumn();
    need($id !== false, 'No ledger account is set for "' . $key . '". Ask your accountant.');
    return (int) $id;
}
/** The open financial period for a date. A calendar month is opened when none exists yet. $ending also accepts a period that is being closed. */
function open_period(int $t, string $date, bool $ending = false): int
{
    $find = static fn(): ?array => one('SELECT id, status FROM financial_periods WHERE tenant_id = ? AND start_date <= ? AND end_date >= ?', [$t, $date, $date]);
    $p = $find();
    if ($p === null) {
        $d = new DateTimeImmutable($date);
        try { q('INSERT INTO financial_periods (tenant_id, name, start_date, end_date) VALUES (?,?,?,?)', [$t, $d->format('F Y'), $d->format('Y-m-01'), $d->format('Y-m-t')]); }
        catch (PDOException $x) { if (!is_duplicate($x) && ($x->errorInfo[0] ?? '') !== '45000') { throw $x; } }
        $p = $find();
    }
    need($p !== null && ($p['status'] === 'open' || ($ending && $p['status'] === 'closing')), 'The accounting period for ' . show_date($date) . ' is not open. Ask your accountant.');
    return (int) $p['id'];
}
/**
 * Writes and posts a journal. Returns its ID.
 * $h: branch, date, currency, source, reference, description, and for a reversal: reversal_of, reason.
 * Entries made by an accountant also give type, and either wait (true: it waits for approval) or maker and approver.
 * $lines: [branch, ledger account, signed amount (+ debit, - credit), customer ID or null, sub-ledger type or null, sub-ledger ID or null, note or none]
 */
function post_journal(int $t, array $h, array $lines): int
{
    $net = [];
    foreach ($lines as $l) { $net[$l[0]] = bcadd($net[$l[0]] ?? '0', $l[2], 4); }
    foreach ($net as $branch => $n) { if (count($net) > 1 && bccomp($n, '0', 4) !== 0) { $lines[] = [$branch, gl_account($t, 'branch.clearing', $h['date'], $branch), bcmul($n, '-1', 4), null, 'branch_clearing', $branch]; } }
    $who = $GLOBALS['kudixAccount']['id'] ?? null; $reverse = $h['reversal_of'] ?? null; $type = $h['type'] ?? ($reverse === null ? 'automatic' : 'reversal');
    q('INSERT INTO journal_entries (tenant_id, branch_id, reference, entry_date, period_id, entry_type, source_type, source_reference, description, currency, reversal_of_id, reversal_reason, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
        [$t, $h['branch'], tenant_number($t, 'journal', 'JV-', 7), $h['date'], open_period($t, $h['date'], in_array($type, ['adjustment', 'closing'], true)), $type, $h['source'], $h['reference'], mb_substr($h['description'], 0, 255), $h['currency'], $reverse, $h['reason'] ?? null, $h['maker'] ?? $who]);
    $id = (int) $GLOBALS['db']->lastInsertId(); $n = 0;
    foreach ($lines as $l) { [$branch, $gl, $amount, $customer, $kind, $sub] = $l;
        $side = bccomp($amount, '0', 4); if ($side === 0) { continue; }
        q('INSERT INTO journal_lines (tenant_id, branch_id, journal_entry_id, line_no, gl_account_id, debit, credit, customer_id, subledger_type, subledger_id, narration) VALUES (?,?,?,?,?,?,?,?,?,?,?)', [$t, $branch, $id, ++$n, $gl, $side > 0 ? $amount : '0', $side < 0 ? ltrim($amount, '-') : '0', $customer, $kind, $sub, $l[6] ?? null]);
    }
    if (!empty($h['wait'])) { q("UPDATE journal_entries SET status = 'pending_approval' WHERE tenant_id = ? AND id = ?", [$t, $id]); return $id; }
    q("UPDATE journal_entries SET status = 'posted', approved_by = ?, posted_by = ? WHERE tenant_id = ? AND id = ?", [$h['approver'] ?? null, $who, $t, $id]);
    return $id;
}
/** Posts the mirror image of a journal, dated in the current business day. */
function reverse_journal(int $t, int $journal, string $date, string $reference, string $reason, ?int $maker = null, ?int $approver = null): int
{
    $j = one('SELECT * FROM journal_entries WHERE tenant_id = ? AND id = ?', [$t, $journal]); $lines = [];
    foreach (q('SELECT * FROM journal_lines WHERE tenant_id = ? AND journal_entry_id = ? ORDER BY line_no', [$t, $journal]) as $l) { $lines[] = [(int) $l['branch_id'], (int) $l['gl_account_id'], bcsub($l['credit'], $l['debit'], 4), $l['customer_id'], $l['subledger_type'], $l['subledger_id'], $l['narration']]; }
    return post_journal($t, ['maker' => $maker, 'approver' => $approver, 'branch' => (int) $j['branch_id'], 'date' => $date, 'currency' => $j['currency'], 'source' => $j['source_type'], 'reference' => $reference, 'description' => 'Reversal of ' . $j['reference'], 'reversal_of' => $journal, 'reason' => $reason], $lines);
}

function lock_cash(int $t, int $id): array { $c = one('SELECT * FROM cash_accounts WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($c !== null && $c['is_active'], 'That till or vault is not available.'); return $c; }
/** The open session of a till, locked, or null. */
function till_session(int $t, int $cashId): ?array { return one("SELECT s.* FROM teller_sessions s JOIN tellers l ON l.tenant_id = s.tenant_id AND l.id = s.teller_id WHERE s.tenant_id = ? AND l.cash_account_id = ? AND s.status = 'open' FOR UPDATE", [$t, $cashId]); }
/** Cash that is set aside for transfers which were approved or are on the way. Nothing else may use it. */
function cash_reserved(int $t, int $cash, int $but = 0): string { return bcadd((string) q("SELECT COALESCE(SUM(amount), 0) FROM cash_transfers WHERE tenant_id = ? AND from_cash_account_id = ? AND status IN ('approved','dispatched') AND id <> ?", [$t, $cash, $but])->fetchColumn(), '0', 4); }
/** Why a till is stopped because of an unresolved difference, or null. The institution sets the amount under Rules. */
function till_stopped(int $t, int $cash, string $date): ?string
{
    $max = policy($t, 'cash.case_stop', $date); if ($max === '') { return null; } $k = one("SELECT reference, amount FROM cash_cases WHERE tenant_id = ? AND cash_account_id = ? AND status <> 'resolved' AND amount > ? ORDER BY id LIMIT 1", [$t, $cash, $max]);
    return $k === null ? null : 'This till is stopped until management has decided about the difference ' . $k['reference'] . ' of ' . money($k['amount']) . '.';
}
/** What an officer is told while the till is closed. */
function no_till(): string { return function_exists('gf_only') && gf_only() ? 'Your till is not open yet. The General Manager or the accountant opens it.' : 'Open your till first.'; }
/** With the three roles, the General Manager and the accountant take money now and then. Their own till is made at their first entry and is open whenever they use it, because they are the ones who open tills. Nothing is paid out of it: its payout limit is zero. */
function desk_till(int $t, array $day): void
{
    $me = $GLOBALS['kudixAccount']; $id = (int) $me['id']; if (!function_exists('gf_only') || !gf_only() || !in_array($me['permissions']['teller_sessions.approve'] ?? 'own', ['branch', 'tenant'], true)) { return; }
    $l = one('SELECT * FROM tellers WHERE tenant_id = ? AND user_id = ? FOR UPDATE', [$t, $id]);
    if ($l === null) {
        $b = (int) q("SELECT b.id FROM branches b LEFT JOIN user_branches x ON x.tenant_id = b.tenant_id AND x.branch_id = b.id AND x.user_id = ? WHERE b.tenant_id = ? AND b.status = 'active' ORDER BY x.branch_id IS NULL, b.is_head_office DESC, b.id LIMIT 1", [$id, $t])->fetchColumn(); need($b > 0, 'There is no open branch.'); $code = tenant_number($t, 'till', 'T', 4); $name = mb_substr('Till ' . ltrim(substr($code, 1), '0') . ', ' . $me['full_name'], 0, 150);
        q("INSERT INTO cash_accounts (tenant_id, branch_id, code, name, cash_type, gl_account_id, custodian_user_id, currency) VALUES (?,?,?,?, 'till', ?,?,?)", [$t, $b, $code, $name, gl_account($t, 'cash.till', $day['business_date'], $b), $id, $day['currency']]); $cash = (int) $GLOBALS['db']->lastInsertId();
        q('INSERT INTO tellers (tenant_id, branch_id, user_id, cash_account_id, teller_code, deposit_limit, withdrawal_limit) VALUES (?,?,?,?,?, 0, 0)', [$t, $b, $id, $cash, $code]); $l = one('SELECT * FROM tellers WHERE tenant_id = ? AND user_id = ?', [$t, $id]);
        audit('teller.created', 'success', ['branch_id' => $b, 'target_type' => 'teller', 'target_id' => $l['id'], 'after' => ['staff' => $me['full_name'], 'withdrawal_limit' => '0', 'own_till' => true]]);
    }
    if ($l['status'] !== 'active' || one("SELECT id FROM teller_sessions WHERE tenant_id = ? AND teller_id = ? AND status <> 'closed'", [$t, $l['id']]) !== null) { return; } need_open_branch($t, (int) $l['branch_id']); $cash = lock_cash($t, (int) $l['cash_account_id']);
    q("INSERT INTO teller_sessions (tenant_id, branch_id, teller_id, session_number, business_date, opening_balance, opened_at, opened_by) VALUES (?,?,?,?,?,?, UTC_TIMESTAMP(), ?)", [$t, $l['branch_id'], $l['id'], tenant_number($t, 'session', 'TS-'), $day['business_date'], $cash['balance'], $id]);
    audit('till.opened', 'success', ['branch_id' => $l['branch_id'], 'target_type' => 'teller_session', 'target_id' => (int) $GLOBALS['db']->lastInsertId(), 'after' => ['opening' => $cash['balance'], 'date' => $day['business_date'], 'cashier' => $me['full_name']]]);
}
/** The cash place of an entry that is taken back, locked, with its session. With the three roles neither an open till nor cash still in it is needed: what was already moved to the vault comes back from there first. $kind is gf, loan or fee. */
function cash_of_entry(int $t, array $day, array $c, string $kind): array
{
    $cash = lock_cash($t, (int) $c['cash_account_id']); $s = till_session($t, (int) $cash['id']); if ($cash['cash_type'] === 'vault') { return [$cash, null]; }
    if (!function_exists('gf_only') || !gf_only()) { need($s !== null && $s['business_date'] === $day['business_date'], $cash['name'] . ' must be open, because the cash goes back through the same till.'); return [$cash, $s]; }
    if ($c['direction'] === 'out') { return [$cash, $s]; }
    $busy = $s === null && one("SELECT s.id FROM teller_sessions s JOIN tellers l ON l.tenant_id = s.tenant_id AND l.id = s.teller_id WHERE s.tenant_id = ? AND l.cash_account_id = ? AND s.status = 'pending_close'", [$t, $cash['id']]) !== null; $n = $c['amount'];
    if (!$busy && bccomp(bcsub($cash['balance'], cash_reserved($t, (int) $cash['id']), 4), $n, 4) >= 0) { return [$cash, $s]; }
    $v = one("SELECT id FROM cash_accounts WHERE tenant_id = ? AND branch_id = ? AND cash_type = 'vault' AND is_active = 1 ORDER BY id LIMIT 1", [$t, $cash['branch_id']]); need($v !== null, 'This branch has no vault that could give the cash back.'); $v = lock_cash($t, (int) $v['id']); $me = (int) $GLOBALS['kudixAccount']['id']; $user = (int) $cash['custodian_user_id'];
    need(bccomp($v['balance'], $n, 4) >= 0, ($busy ? $cash['name'] . ' is being counted now, and ' . $v['name'] . ' does not hold ' . money($n, $cash['currency']) . '. Finish the count first.' : 'Neither ' . $cash['name'] . ' nor ' . $v['name'] . ' holds ' . money($n, $cash['currency']) . ' to give back.'));
    $ref = tenant_number($t, 'cash_banking', 'HI-'); $j = post_journal($t, ['branch' => (int) $cash['branch_id'], 'date' => $day['business_date'], 'currency' => $cash['currency'], 'source' => 'cash', 'reference' => $ref, 'description' => $v['name'] . ' to ' . $cash['name'] . ', to give cash back'], [[(int) $cash['branch_id'], (int) $cash['gl_account_id'], $n, null, 'cash_account', (int) $cash['id']], [(int) $v['branch_id'], (int) $v['gl_account_id'], '-' . $n, null, 'cash_account', (int) $v['id']]]);
    $o = ['journal' => $j, 'date' => $day['business_date'], 'type' => 'transfer', 'source' => 'cashier_banking', 'reference' => $ref, 'notes' => 'To give cash back', 'through' => true]; move_cash($t, $v, null, 'out', $n, $o); move_cash($t, $cash, $s, 'in', $n, $o);
    // The confirmed cash of the officer goes down by the same amount.
    if ($user > 0) { $part = static fn(string $k): string => $k === $kind ? '-' . $n : '0'; q("INSERT INTO cashier_bankings (tenant_id, branch_id, user_id, business_date, currency, amount, gf_amount, loan_amount, fee_amount, note, reference, cash_account_id, status, journal_entry_id, decided_by, decided_at, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?, 'received', ?,?, UTC_TIMESTAMP(), ?)", [$t, $cash['branch_id'], $user, $day['business_date'], $cash['currency'], '-' . $n, $part('gf'), $part('loan'), $part('fee'), 'Cash left the vault again to be given back', $ref, $cash['id'], $j, $me, $me]); }
    audit('cash.returned_for_reversal', 'success', ['branch_id' => $cash['branch_id'], 'target_type' => 'cash_account', 'target_id' => $cash['id'], 'after' => ['reference' => $ref, 'receipt' => $c['source_reference'], 'amount' => $n, 'from' => $v['name'], 'journal' => $j]]); return [$cash, $s];
}
/** The signed-in teller's own till, locked and open for the current business day. */
function my_till(int $t, array $day): array
{
    $l = one("SELECT * FROM tellers WHERE tenant_id = ? AND user_id = ? AND status = 'active'", [$t, $GLOBALS['kudixAccount']['id']]); need($l !== null, 'You do not have a till. Ask your administrator to set one up.');
    $cash = lock_cash($t, (int) $l['cash_account_id']); $s = till_session($t, (int) $cash['id']);
    need($s !== null, no_till()); need($s['business_date'] === $day['business_date'], function_exists('gf_only') && gf_only() ? 'Your till is still open from an earlier business day. The General Manager or the accountant closes it.' : 'Your till was opened on an earlier business day. Count and close it first.');
    $stop = till_stopped($t, (int) $cash['id'], $day['business_date']); need($stop === null, (string) $stop); return ['teller' => $l, 'cash' => $cash, 'session' => $s];
}
/** Records one cash movement. $x: journal, date, type, source, reference, customer, notes, maker, approver, reversal_of, reason, transfer (the cash transfer it belongs to). */
function move_cash(int $t, array &$cash, ?array $session, string $direction, string $amount, array $x): void
{
    $new = $direction === 'in' ? bcadd($cash['balance'], $amount, 4) : bcsub($cash['balance'], $amount, 4);
    need(bccomp($new, '0', 4) >= 0, 'There is not enough cash in ' . $cash['name'] . '.');
    if ($direction === 'out') { $aside = cash_reserved($t, (int) $cash['id'], (int) ($x['transfer'] ?? 0)); need(bccomp($new, $aside, 4) >= 0, money($aside, $cash['currency']) . ' in ' . $cash['name'] . ' is set aside for a cash transfer. Finish or cancel the transfer first.'); }
    need($direction === 'out' || $cash['max_balance'] === null || isset($x['reversal_of']) || isset($x['through']) || $x['type'] === 'overage' || bccomp($new, $cash['max_balance'], 4) <= 0, $cash['name'] . ' would hold more than its limit of ' . money($cash['max_balance'] ?? '0', $cash['currency']) . '. Move cash out first.');
    $me = $GLOBALS['kudixAccount']['id'] ?? null;
    q("INSERT INTO cash_transactions (tenant_id, branch_id, reference, txn_date, currency, amount, status, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, cash_account_id, teller_session_id, direction, txn_type, customer_id, source_type, source_reference, balance_after) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [$t, $cash['branch_id'], tenant_number($t, 'cash', 'CA-', 7), $x['date'], $cash['currency'], $amount, $x['journal'], $x['reversal_of'] ?? null, $x['reason'] ?? null, $x['maker'] ?? $me, $x['approver'] ?? null, isset($x['approver']) ? gmdate('Y-m-d H:i:s') : null, $me, $x['notes'] ?? null, $cash['id'], $session['id'] ?? null, $direction, $x['type'], $x['customer'] ?? null, $x['source'], $x['reference'], $new]);
    if (isset($x['reversal_of'])) { q("UPDATE cash_transactions SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $x['reversal_of']]); }
    q('UPDATE cash_accounts SET balance = ? WHERE tenant_id = ? AND id = ?', [$new, $t, $cash['id']]); $cash['balance'] = $new;
    // A shortage or overage explains the count. It is not part of the session's own movements.
    if ($session !== null && !in_array($x['type'], ['shortage', 'overage'], true)) { q('UPDATE teller_sessions SET ' . ($direction === 'in' ? 'total_in = total_in' : 'total_out = total_out') . ' + ? WHERE tenant_id = ? AND id = ?', [$amount, $t, $session['id']]); }
}

function once_field(): string { return '<input type="hidden" name="once" value="' . bin2hex(random_bytes(16)) . '">'; }
/** Runs a financial action once per form. Returns [result, true when it had already been done]. */
function once(int $t, string $action, array $request, callable $work): array
{
    $key = input('once', 32); $me = $GLOBALS['kudixAccount']['id']; need(preg_match('/^[a-f0-9]{32}$/', $key) === 1, 'This form has expired. Open the page again.');
    $hash = hash('sha256', json_encode([$me, $request], JSON_THROW_ON_ERROR));
    try { q("INSERT INTO idempotency_keys (tenant_id, action_code, idem_key, request_hash, actor_type, actor_id, expires_at) VALUES (?,?,?,?, 'tenant_user', ?, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 7 DAY))", [$t, $action, $key, $hash, $me]); }
    catch (PDOException $x) {
        if (!is_duplicate($x)) { throw $x; }
        $old = one('SELECT request_hash, status, result_reference FROM idempotency_keys WHERE tenant_id = ? AND action_code = ? AND idem_key = ?', [$t, $action, $key]);
        need($old !== null && $old['status'] === 'completed' && hash_equals($old['request_hash'], $hash), 'This form was already used for a different entry. Open the page again.');
        return [(string) $old['result_reference'], true];
    }
    $result = (string) $work();
    q("UPDATE idempotency_keys SET status = 'completed', result_reference = ?, completed_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND action_code = ? AND idem_key = ?", [$result, $t, $action, $key]);
    return [$result, false];
}
/** New customers, accounts and till sessions need an active branch. */
function need_open_branch(int $t, int $branch): array { $b = one('SELECT * FROM branches WHERE tenant_id = ? AND id = ?', [$t, $branch]); need($b !== null && $b['status'] === 'active', 'That branch is not open for new business.'); return $b; }
// KUDIX:BLOCK POSTING END

// KUDIX:BLOCK GF START
// The guaranteed fund and the two account numbers of each customer.
//
//  * Every customer has a loan repayment account and a guaranteed fund account. Both numbers end in the same digits: 100000001000 and 200000001000.
//  * The guaranteed fund account holds the customer's own money. It earns nothing and never leaves the institution without approval.
//  * A loan needs a share of its amount in the guaranteed fund, set on the loan product. That share is held from the moment the application is
//    submitted until the loan is paid, refused or withdrawn. The held part cannot be taken out.
//  * When a customer cannot pay, the guaranteed fund pays the loan. The General Manager must approve that. When the General Manager enters it, it is posted at once.
//  * The guaranteed fund is paid back in cash only to a customer without a loan to pay, and only after approval.

const GF_FIRST_NUMBER = '100000001000';
/** Gives a new customer both accounts. Call inside attempt(). Returns [loan repayment number, guaranteed fund number]. */
function open_customer_accounts(int $t, array $day, int $customer, int $branch, string $name): array
{
    $n = (string) ((int) tenant_number($t, 'customer_account', '', 0) - 1); $loan = bcadd(GF_FIRST_NUMBER, $n, 0); $gf = bcadd($loan, '100000000000', 0);
    q('UPDATE customers SET loan_account_number = ? WHERE tenant_id = ? AND id = ?', [$loan, $t, $customer]); $p = one('SELECT * FROM savings_products WHERE tenant_id = ? AND is_guarantee_fund = 1 ORDER BY id LIMIT 1', [$t]); need($p !== null, 'This institution has no guaranteed fund yet. Ask your administrator to upgrade the database.');
    q("INSERT INTO savings_accounts (tenant_id, branch_id, account_number, customer_id, savings_product_id, account_name, currency, status, opened_on, opened_by) VALUES (?,?,?,?,?,?,?, 'active', ?, ?)", [$t, $branch, $gf, $customer, $p['id'], mb_substr($name, 0, 190), $p['currency'], $day['business_date'], $GLOBALS['kudixAccount']['id'] ?? null]);
    return [$loan, $gf];
}
/** The customer's guaranteed fund account, or null. */
function gf_account(int $t, int $customer, bool $lock = false): ?array { return one("SELECT a.* FROM savings_accounts a JOIN savings_products p ON p.tenant_id = a.tenant_id AND p.id = a.savings_product_id AND p.is_guarantee_fund = 1 WHERE a.tenant_id = ? AND a.customer_id = ? ORDER BY a.status = 'closed', a.id LIMIT 1" . ($lock ? ' FOR UPDATE' : ''), [$t, $customer]); }
/** Guaranteed fund that is not held for a loan. */
function gf_free(?array $a): string { $v = $a === null || $a['status'] !== 'active' ? '0' : bcsub($a['ledger_balance'], $a['hold_amount'], 4); return bccomp($v, '0', 4) < 0 ? '0.0000' : bcadd($v, '0', 4); }
/** Guaranteed fund that a loan of this amount needs. Rounded up, so that the share is never short. */
function gf_needed(?string $percent, string $amount, int $decimals): string
{
    if ($percent === null) { return '0.0000'; } $exact = bcdiv(bcmul($amount, $percent, 12), '100', 12); $cut = bcadd($exact, '0', $decimals);
    return bcadd(bccomp($exact, $cut, 12) > 0 ? bcadd($cut, bcdiv('1', bcpow('10', (string) $decimals), $decimals), $decimals) : $cut, '0', 4);
}
function gf_hold(int $t, int $application, bool $lock = false): ?array { return one("SELECT * FROM savings_holds WHERE tenant_id = ? AND source_type = 'loan_gf' AND source_reference = ? AND status = 'active' LIMIT 1" . ($lock ? ' FOR UPDATE' : ''), [$t, (string) $application]); }
/** What the guaranteed fund can pay for one loan: the part held for it and the part held for nothing. */
function gf_usable(int $t, ?array $a, int $application): string { return $a === null || $a['status'] !== 'active' ? '0.0000' : bcadd(gf_free($a), gf_hold($t, $application)['amount'] ?? '0', 4); }
/** Holds this much of the guaranteed fund for an application, in place of what is held for it now. 0 lets it go. $ended says what became of the old hold. */
function hold_gf(int $t, int $application, int $customer, string $amount, string $why, string $ended = 'released'): void
{
    $a = gf_account($t, $customer, true); $h = $a === null ? null : gf_hold($t, $application, true); $had = $h['amount'] ?? '0'; if (bccomp($had, $amount, 4) === 0) { return; }
    need($a !== null && $a['status'] === 'active', 'This customer has no guaranteed fund account that can be used.'); need(bccomp($amount, $had, 4) <= 0 || bccomp(bcadd(gf_free($a), $had, 4), $amount, 4) >= 0, 'The guaranteed fund has ' . money(bcadd(gf_free($a), $had, 4), $a['currency']) . ' free, but this loan needs ' . money($amount, $a['currency']) . '. Take a guaranteed fund deposit into account ' . $a['account_number'] . ' first.');
    $me = $GLOBALS['kudixAccount']['id'] ?? null; if ($h !== null) { q('UPDATE savings_holds SET status = ?, released_by = ?, released_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND id = ?', [$ended, $me, $t, $h['id']]); }
    if (bccomp($amount, '0', 4) > 0) { q("INSERT INTO savings_holds (tenant_id, savings_account_id, amount, reason, source_type, source_reference, placed_by) VALUES (?,?,?,?, 'loan_gf', ?, ?)", [$t, $a['id'], $amount, mb_substr($why, 0, 255), (string) $application, $me]); }
    q('UPDATE savings_accounts SET hold_amount = hold_amount - ? + ? WHERE tenant_id = ? AND id = ?', [$had, $amount, $t, $a['id']]);
    q('INSERT INTO savings_account_events (tenant_id, savings_account_id, event_type, old_status, new_status, reason, performed_by) VALUES (?,?,?,?,?,?,?)', [$t, $a['id'], bccomp($amount, $had, 4) > 0 ? 'hold_placed' : 'hold_released', $a['status'], $a['status'], mb_substr($why . ': ' . money($had) . ' to ' . money($amount), 0, 500), $me]);
}
/** Lets the guaranteed fund go when an application ends or its loan is paid. */
function release_gf(int $t, int $application, int $customer, string $why): void { if (gf_hold($t, $application) !== null) { hold_gf($t, $application, $customer, '0', $why); } }
/** Holds the guaranteed fund again after a payment was taken back: what the loan needs, or as much of it as is there. */
function restore_gf(int $t, int $application, int $customer, string $why): void
{
    $need = (string) q('SELECT gf_required FROM loan_applications WHERE tenant_id = ? AND id = ?', [$t, $application])->fetchColumn(); $a = gf_account($t, $customer, true); $can = gf_usable($t, $a, $application); $to = bccomp($need, $can, 4) > 0 ? $can : $need; if ($a !== null && $a['status'] === 'active') { hold_gf($t, $application, $customer, $to, $why); }
}
/** Works out a loan's guaranteed fund rule for a product: null when the General Manager has not set it yet. */
function gf_rule(array $product): ?string { return $product['gf_percent'] === null ? null : (string) $product['gf_percent']; }
function gf_share(string $percent): string { return rtrim(rtrim(bcadd($percent, '0', 2), '0'), '.') . '%'; }
// KUDIX:BLOCK GF END
// KUDIX:BLOCK LOANLIMIT START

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
// KUDIX:BLOCK LOANLIMIT END

// KUDIX:BLOCK LOANS START
// Loan rules: terms, schedules, disbursement, repayment, daily interest, penalties, restructuring, write-off and reversals.
//
//  * An approved loan keeps its own copy of the product's rules. Later product changes never touch it.
//  * Interest comes from the schedule. Each instalment's interest is earned evenly over its days, in whole pesewas.
//    Paying late brings a penalty, not extra interest. Paying early changes nothing until the loan is settled early.
//  * A schedule is never rewritten. Restructuring and early settlement add a new version.
//  * Fees and penalties are income when charged. While accrual is suspended, interest is income only when paid and no penalty is added.
//  * loans.accrued_interest is the interest receivable in the ledger. It is below zero while a customer has paid interest ahead.
//  * Lock order: business day, till, savings accounts by ascending ID, loans by ascending ID, number series.

const LOAN_FREQUENCY = ['monthly' => 'Every month', 'weekly' => 'Every week', 'biweekly' => 'Every two weeks', 'daily' => 'Every day, Monday to Friday', 'quarterly' => 'Every three months', 'bullet' => 'Once, at the end'];
const LOAN_METHODS = ['flat' => 'Flat: on the original amount', 'reducing_equal_instalment' => 'Reducing balance, equal instalments', 'reducing_equal_principal' => 'Reducing balance, equal principal'];
const LOAN_RATE_PERIODS = ['month' => 'a month', 'year' => 'a year', 'week' => 'a week', 'day' => 'a day'];
const LOAN_FEE_WHEN = ['before_application' => 'Paid before the loan is applied for', 'deduct_at_disbursement' => 'Taken from the loan', 'upfront' => 'Paid before the loan is given', 'spread_over_instalments' => 'Added to the instalments'];
const LOAN_SETTLEMENT = ['interest_to_date' => 'Interest up to that day only', 'rebate' => 'Part of the unearned interest is given up', 'full_interest' => 'All interest is still due'];
const LOAN_PARTS = ['penalty' => 'Penalties', 'fee' => 'Fees', 'interest' => 'Interest', 'principal' => 'Principal'];
const LOAN_COLUMNS = ['penalty' => 'penalty', 'fee' => 'fees', 'interest' => 'interest', 'principal' => 'principal'];
const LOAN_LIVE = ['active', 'in_arrears'];
const COLLATERAL_TYPES = ['vehicle' => 'Vehicle', 'land' => 'Land or building', 'equipment' => 'Equipment', 'stock' => 'Stock or goods', 'savings' => 'Savings or deposit', 'household' => 'Household items', 'other' => 'Other'];

function plus_days(string $date, int $n): string { return (new DateTimeImmutable($date))->modify(($n < 0 ? '' : '+') . $n . ' days')->format('Y-m-d'); }
function days_between(string $from, string $to): int { return (int) (new DateTimeImmutable($from))->diff(new DateTimeImmutable($to))->format('%r%a'); }
/** Adds whole months, using the last day when a month is too short. */
function plus_months(string $date, int $n): string { $d = new DateTimeImmutable($date); $m = $d->modify('first day of this month')->modify("+$n months"); return $m->setDate((int) $m->format('Y'), (int) $m->format('n'), min((int) $d->format('j'), (int) $m->format('t')))->format('Y-m-d'); }

/** The rules a loan keeps for its whole life, with its fees worked out on the approved amount. */
function loan_terms(int $t, array $product, string $principal, string $date, int $decimals): array
{
    $keep = ['code', 'name', 'repayment_frequency', 'interest_method', 'interest_rate', 'rate_period', 'day_count', 'grace_type', 'grace_instalments', 'non_working_day_rule', 'first_repayment_days', 'income_recognition', 'suspend_accrual_days', 'allocation_strategy', 'allocation_order', 'penalty_method', 'penalty_rate', 'penalty_amount', 'penalty_grace_days', 'penalty_cap_percent', 'early_settlement_rule', 'rebate_percent', 'min_guarantors', 'collateral_required', 'allow_refinance'];
    $r = array_intersect_key($product, array_flip($keep)); $r['fees'] = []; if ($product['non_working_day_rule'] !== 'none') { $r['holidays'] = holidays($t ?: (int) ($product['tenant_id'] ?? 0), $date); }
    foreach (q("SELECT * FROM fee_definitions WHERE tenant_id = ? AND loan_product_id = ? AND is_active = 1 AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) ORDER BY id", [$t, $product['id'], $date, $date]) as $f) {
        $v = $f['calculation'] === 'fixed' ? $f['amount'] : bcdiv(bcmul($principal, (string) $f['rate'], 12), '100', 12); if ($f['min_amount'] !== null && bccomp($v, $f['min_amount'], 12) < 0) { $v = $f['min_amount']; } if ($f['max_amount'] !== null && bccomp($v, $f['max_amount'], 12) > 0) { $v = $f['max_amount']; }
        $v = money_round($v, $decimals); if (bccomp($v, '0', 4) > 0) { $r['fees'][] = ['id' => (int) $f['id'], 'name' => $f['name'], 'kind' => $f['event_code'] === 'loan_insurance' ? 'insurance' : 'fee', 'when' => $f['collection'], 'amount' => $v, 'gl' => $f['income_gl_account_id']]; }
    }
    return $r;
}
function fees_total(array $terms, string $when): string { $s = '0'; foreach ($terms['fees'] as $f) { if ($f['when'] === $when) { $s = bcadd($s, $f['amount'], 4); } } return $s; }
/** Interest for one instalment period, as a fraction. A year is 12 months, 52 weeks or 260 days to pay on, Monday to Friday; a rate for a day counts every day of the year. A single repayment counts its term in months. */
function period_rate(array $x): string
{
    $year = bcmul((string) $x['interest_rate'], (string) ['month' => 12, 'year' => 1, 'week' => 52, 'day' => (int) $x['day_count']][$x['rate_period']], 12);
    return bcdiv($year, bcmul('100', (string) ['monthly' => 12, 'bullet' => 12, 'quarterly' => 4, 'weekly' => 52, 'biweekly' => 26, 'daily' => 260][$x['repayment_frequency']], 0), 20);
}
/** A number of days from Monday to Friday after a date. A Saturday or Sunday first becomes the Monday after it. */
function plus_workdays(string $date, int $n): string { $w = (int) (new DateTimeImmutable($date))->format('N'); if ($w > 5) { $date = plus_days($date, 8 - $w); $w = 1; } $rest = $n % 5; return plus_days($date, intdiv($n, 5) * 7 + $rest + ($w + $rest > 5 ? 2 : 0)); }
/** The date a number of instalment periods after another date. Daily repayments leave out Saturdays and Sundays. */
function plus_periods(string $frequency, string $date, int $n): string { return match ($frequency) { 'daily' => plus_workdays($date, $n), 'weekly' => plus_days($date, 7 * $n), 'biweekly' => plus_days($date, 14 * $n), 'quarterly' => plus_months($date, 3 * $n), default => plus_months($date, $n) }; }
/** The first repayment after a date: after the days of grace of the product or, without them, one instalment period later. */
function first_due(array $terms, string $start, int $term): string { $days = $terms['first_repayment_days'] ?? null; if ($days !== null) { $from = plus_days($start, max(1, (int) $days)); return $terms['repayment_frequency'] === 'bullet' ? plus_months($from, $term) : plus_periods($terms['repayment_frequency'], $from, $terms['grace_type'] === 'principal_and_interest' ? (int) $terms['grace_instalments'] : 0); } return $terms['repayment_frequency'] === 'bullet' ? plus_months($start, $term) : plus_periods($terms['repayment_frequency'], $start, 1 + ($terms['grace_type'] === 'principal_and_interest' ? (int) $terms['grace_instalments'] : 0)); }
/** The number of instalments a customer pays: the term, less any instalments with nothing to pay. */
function paying_count(array $terms, int $term): int { return $terms['repayment_frequency'] === 'bullet' ? 1 : $term - ($terms['grace_type'] === 'principal_and_interest' ? (int) $terms['grace_instalments'] : 0); }
/** Splits an amount into equal parts. The last part takes the rounding difference. */
function split_even(string $total, int $n, int $decimals): array { $each = money_round(bcdiv($total, (string) $n, 12), $decimals); if (bccomp(bcmul($each, (string) ($n - 1), 4), $total, 4) > 0) { $each = bcadd(bcdiv($total, (string) $n, $decimals), '0', 4); } $r = array_fill(0, $n, $each); $r[$n - 1] = bcsub($total, bcmul($each, (string) ($n - 1), 4), 4); return $r; }
/** Instalments of a loan: number, due date, opening balance, principal, interest and fees. */
function loan_plan(array $x, string $principal, int $term, string $first, string $fees, int $dec): array
{
    $n = paying_count($x, $term); $r = period_rate($x); $f = $x['repayment_frequency']; $g = $x['grace_type'] === 'none' || $f === 'bullet' ? 0 : (int) $x['grace_instalments']; $rest = $x['grace_type'] === 'principal' ? $n - $g : $n; $skip = $n - $rest; $quiet = $x['grace_type'] === 'principal_and_interest' ? $g : 0; $int = $pri = [];
    if ($f === 'bullet') { $pri = [$principal]; $int = [money_round(bcmul(bcmul($principal, $r, 20), (string) $term, 20), $dec)]; }
    elseif ($x['interest_method'] === 'flat') {
        // Amount x rate x number of months, with the months as the application shows them: 4 weekly instalments are one month, 13 are three.
        $all = in_array($x['rate_period'], ['month', 'year'], true) ? bcdiv(bcmul(bcmul($principal, (string) $x['interest_rate'], 20), loan_months($f, $term), 20), $x['rate_period'] === 'month' ? '100' : '1200', 20) : bcmul(bcmul($principal, $r, 20), (string) $term, 20); $int = split_even(money_round($all, $dec), $n, $dec); $pri = [...array_fill(0, $skip, '0.0000'), ...split_even($principal, $rest, $dec)]; }
    else {
        $left = $principal; $even = split_even($principal, $rest, $dec); $pay = '0';
        if ($x['interest_method'] === 'reducing_equal_instalment' && bccomp($r, '0', 20) > 0) { $pow = bcpow(bcadd('1', $r, 20), (string) $rest, 30); $pay = money_round(bcdiv(bcmul(bcmul($principal, $r, 30), $pow, 30), bcsub($pow, '1', 30), 20), $dec); }
        for ($i = 0; $i < $n; $i++) {
            $w = money_round(bcmul($left, $r, 20), $dec); if ($i === 0 && $quiet > 0) { $int[] = bcmul($w, (string) ($quiet + 1), 4); } else { $int[] = $w; }
            $p = $i < $skip ? '0.0000' : ($i === $n - 1 ? $left : (bccomp($pay, '0', 4) > 0 ? bcsub($pay, $w, 4) : $even[$i - $skip])); if (bccomp($p, $left, 4) > 0) { $p = $left; } $pri[] = $p; $left = bcsub($left, $p, 4);
        }
    }
    $fee = bccomp($fees, '0', 4) > 0 ? split_even($fees, $n, $dec) : array_fill(0, $n, '0.0000'); $left = $principal; $items = [];
    for ($i = 0; $i < $n; $i++) {
        $d = $f === 'bullet' ? $first : plus_periods($f, $first, $i); $step = ['next_day' => 1, 'previous_day' => -1][$x['non_working_day_rule']] ?? 0;
        while ($step !== 0 && ((int) (new DateTimeImmutable($d))->format('N') > 5 || in_array($d, $x['holidays'] ?? [], true))) { $d = plus_days($d, $step); }
        $items[] = ['no' => $i + 1, 'due' => $d, 'opening' => $left, 'principal' => $pri[$i], 'interest' => $int[$i], 'fees' => $fee[$i]]; $left = bcsub($left, $pri[$i], 4);
    }
    return $items;
}
/** Adds a schedule version and makes it the current one. $carry holds unpaid interest, fees and penalties brought in as instalment 0. */
function save_schedule(int $t, int $loan, string $reason, array $items, ?array $carry = null): int
{
    $v = 1 + (int) q('SELECT COALESCE(MAX(version_no),0) FROM loan_schedules WHERE tenant_id = ? AND loan_id = ?', [$t, $loan])->fetchColumn(); q('UPDATE loan_schedules SET is_current = 0 WHERE tenant_id = ? AND loan_id = ? AND is_current = 1', [$t, $loan]);
    q('INSERT INTO loan_schedules (tenant_id, loan_id, version_no, reason, created_by) VALUES (?,?,?,?,?)', [$t, $loan, $v, $reason, $GLOBALS['kudixAccount']['id'] ?? null]); $id = (int) $GLOBALS['db']->lastInsertId();
    if ($carry !== null) { array_unshift($items, $carry); }
    foreach ($items as $i) { q('INSERT INTO loan_schedule_items (tenant_id, loan_schedule_id, instalment_no, due_date, opening_principal, principal_due, interest_due, fees_due, penalty_due, closing_principal) VALUES (?,?,?,?,?,?,?,?,?,?)', [$t, $id, $i['no'], $i['due'], $i['opening'], $i['principal'], $i['interest'], $i['fees'], $i['penalty'] ?? '0', bcsub($i['opening'], $i['principal'], 4)]); }
    return $id;
}

/** Locks a loan and adds its terms, customer and current instalments. */
function lock_loan(int $t, int $id): array { $l = one('SELECT * FROM loans WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($l !== null, 'That loan was not found.'); return open_loan($t, $l); }
function open_loan(int $t, array $l): array
{
    $l['terms'] = json_decode($l['terms_snapshot'], true, 32, JSON_THROW_ON_ERROR); $l['customer'] = one('SELECT * FROM customers WHERE tenant_id = ? AND id = ?', [$t, $l['customer_id']]);
    $s = one('SELECT s.*, (SELECT r.effective_date FROM loan_restructures r WHERE r.tenant_id = s.tenant_id AND r.new_schedule_id = s.id) AS began FROM loan_schedules s WHERE s.tenant_id = ? AND s.loan_id = ? AND s.is_current = 1', [$t, $l['id']]); $l['schedule'] = $s; $l['began'] = $s['began'] ?? $l['disbursed_on'];
    $l['items'] = $s === null ? [] : q('SELECT * FROM loan_schedule_items WHERE tenant_id = ? AND loan_schedule_id = ? ORDER BY instalment_no', [$t, $s['id']])->fetchAll(); return $l;
}
/** All running loans with their present schedule, locked and loaded in groups. For the day close, where one by one takes too long. The customer is left out. */
function running_loans(int $t): Generator
{
    foreach (array_chunk(q("SELECT id FROM loans WHERE tenant_id = ? AND status IN ('active','in_arrears') ORDER BY id", [$t])->fetchAll(PDO::FETCH_COLUMN), 250) as $part) {
        $in = implode(',', array_fill(0, count($part), '?')); $loans = q("SELECT * FROM loans WHERE tenant_id = ? AND id IN ($in) ORDER BY id FOR UPDATE", [$t, ...$part])->fetchAll(); $plans = $items = [];
        foreach (q("SELECT s.*, (SELECT r.effective_date FROM loan_restructures r WHERE r.tenant_id = s.tenant_id AND r.new_schedule_id = s.id) AS began FROM loan_schedules s WHERE s.tenant_id = ? AND s.loan_id IN ($in) AND s.is_current = 1", [$t, ...$part]) as $s) { $plans[$s['loan_id']] = $s; }
        foreach (q("SELECT i.* FROM loan_schedules s JOIN loan_schedule_items i ON i.tenant_id = s.tenant_id AND i.loan_schedule_id = s.id WHERE s.tenant_id = ? AND s.loan_id IN ($in) AND s.is_current = 1 ORDER BY i.loan_schedule_id, i.instalment_no", [$t, ...$part]) as $i) { $items[$i['loan_schedule_id']][] = $i; }
        foreach ($loans as $l) { $s = $plans[$l['id']] ?? null; yield ['terms' => json_decode($l['terms_snapshot'], true, 32, JSON_THROW_ON_ERROR), 'schedule' => $s, 'began' => $s['began'] ?? $l['disbursed_on'], 'items' => $s === null ? [] : ($items[$s['id']] ?? [])] + $l; }
    }
}
function item_left(array $i, string $part): string { $c = LOAN_COLUMNS[$part]; return bcsub($i["{$c}_due"], $i["{$c}_paid"], 4); }
function item_owed(array $i): string { $s = '0'; foreach (LOAN_PARTS as $p => $_) { $s = bcadd($s, item_left($i, $p), 4); } return $s; }
/** What is unpaid on a date: in all, due by then, overdue, and how many days the oldest unpaid instalment is late. */
function loan_position(array $l, string $date): array
{
    $r = ['total' => '0', 'due' => '0', 'overdue' => '0', 'days' => 0, 'next' => null] + array_fill_keys(array_keys(LOAN_PARTS), '0');
    foreach ($l['items'] as $i) {
        foreach (LOAN_PARTS as $p => $_) { $r[$p] = bcadd($r[$p], item_left($i, $p), 4); } $o = item_owed($i); $r['total'] = bcadd($r['total'], $o, 4); if (bccomp($o, '0', 4) === 0) { continue; }
        if ($i['due_date'] <= $date) { $r['due'] = bcadd($r['due'], $o, 4); } if ($i['due_date'] < $date) { $r['overdue'] = bcadd($r['overdue'], $o, 4); $r['days'] = max($r['days'], days_between($i['due_date'], $date)); } if ($r['next'] === null && $i['due_date'] >= $date) { $r['next'] = $i; }
    }
    return $r;
}
/** Interest earned by the morning of a date, less interest paid. Each instalment earns evenly from the previous due date to its own. */
function earned_unpaid(array $l, string $date, int $dec): string
{
    $sum = '0'; $from = $l['began'];
    foreach ($l['items'] as $i) {
        $due = $i['due_date']; $all = days_between($from, $due); $gone = min($all, max(0, days_between($from, $date)));
        $e = (int) $i['instalment_no'] === 0 || $date >= $due ? $i['interest_due'] : ($all <= 0 ? '0' : money_round(bcdiv(bcmul($i['interest_due'], (string) $gone, 8), (string) $all, 12), $dec)); $sum = bcadd($sum, bcsub($e, $i['interest_paid'], 4), 4);
        if ((int) $i['instalment_no'] > 0) { $from = $due; }
    }
    return $sum;
}
/** Updates instalment and loan status from what has been paid. A loan with nothing left is closed. */
function refresh_loan(int $t, int $id, string $date): void
{
    $l = open_loan($t, one('SELECT * FROM loans WHERE tenant_id = ? AND id = ?', [$t, $id])); if (in_array($l['status'], LOAN_LIVE, true)) { save_loan_state($t, $l, $date); }
}
/** Writes what a loaded, running loan owes on a date, if anything changed. Returns [status, whether interest is suspended]. */
function save_loan_state(int $t, array $l, string $date): array
{
    $p = loan_position($l, $date); $id = (int) $l['id'];
    foreach ($l['items'] as $i) {
        $paid = false; foreach (LOAN_PARTS as $k => $_) { $paid = $paid || bccomp($i[LOAN_COLUMNS[$k] . '_paid'], '0', 4) > 0; } $s = bccomp(item_owed($i), '0', 4) === 0 ? 'paid' : ($i['due_date'] < $date ? 'overdue' : ($paid ? 'part_paid' : 'pending'));
        if ($s !== $i['status']) { q('UPDATE loan_schedule_items SET status = ?, paid_on = ? WHERE tenant_id = ? AND id = ?', [$s, $s === 'paid' ? $date : null, $t, $i['id']]); }
    }
    $done = bccomp($p['total'], '0', 4) === 0; $limit = $l['terms']['suspend_accrual_days'];
    $new = ['principal_outstanding' => $p['principal'], 'interest_outstanding' => $p['interest'], 'fees_outstanding' => $p['fee'], 'penalty_outstanding' => $p['penalty'], 'arrears_amount' => $p['overdue'], 'days_overdue' => $p['days'], 'status' => $done ? 'closed' : ($p['days'] > 0 ? 'in_arrears' : 'active'), 'closed_on' => $done ? $date : null, 'accrual_suspended' => !$done && $limit !== null && $p['days'] >= (int) $limit ? 1 : 0]; $same = true;
    foreach ($new as $k => $v) { $same = $same && (in_array($k, ['status', 'closed_on'], true) ? $v === $l[$k] : bccomp((string) $v, (string) $l[$k], 4) === 0); }
    if (!$same) { q('UPDATE loans SET ' . implode(', ', array_map(static fn($k) => "$k = ?", array_keys($new))) . ' WHERE tenant_id = ? AND id = ?', [...array_values($new), $t, $id]); }
    if ($done) { q("UPDATE loan_guarantors SET status = 'released', released_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND loan_application_id = ? AND status = 'verified'", [$t, $l['loan_application_id']]); if ($l['status'] !== 'closed') { release_gf($t, (int) $l['loan_application_id'], (int) $l['customer_id'], 'Loan ' . $l['loan_number'] . ' is paid'); } } return [$new['status'], $new['accrual_suspended'] === 1];
}
/** Ledger lines for a loan: [part, signed amount]. The part names a mapped account. */
function loan_lines(int $t, array $l, string $date, array $parts): array
{
    $b = (int) $l['branch_id']; $id = (int) $l['id']; $r = []; $map = ['principal' => ['loan.principal', 'loan'], 'interest' => ['loan.interest_receivable', 'loan_interest'], 'fee' => ['loan.fees_receivable', 'loan_fees'], 'penalty' => ['loan.penalty_receivable', 'loan_penalty'], 'interest_income' => ['loan.interest_income', 'loan_income'], 'fee_income' => ['loan.fee_income', 'loan_income'], 'penalty_income' => ['loan.penalty_income', 'loan_income'], 'recovery' => ['loan.recovery_income', 'loan_income'], 'allowance' => ['loan.allowance', 'loan_allowance']];
    foreach ($parts as [$k, $n, $gl]) { if (bccomp($n, '0', 4) !== 0) { $r[] = [$b, $gl ?? gl_account($t, $map[$k][0], $date, $b, (int) $l['loan_product_id']), $n, (int) $l['customer_id'], $map[$k][1], $id]; } }
    return $r;
}
function neg(string $n): string { return bcmul($n, '-1', 4); }
function loan_label(array $l): string { return $l['loan_number'] . ' ' . $l['customer']['display_name']; }
/** Records a fee or penalty. Returns its reference. */
function add_charge(int $t, array $l, string $ref, string $date, int $journal, string $kind, string $amount, string $basis, ?int $fee = null, ?int $item = null, ?int $maker = null, ?int $approver = null, string $channel = 'branch'): string
{
    $me = $GLOBALS['kudixAccount']['id'] ?? null; q("INSERT INTO loan_charges (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, created_by, approved_by, approved_at, posted_by, loan_id, loan_schedule_item_id, charge_type, fee_definition_id, calculation_basis) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?)", [$t, $l['branch_id'], $ref, $date, $l['currency'], $amount, $channel, $journal, $maker ?? $me, $approver, $approver === null ? null : gmdate('Y-m-d H:i:s'), $me, $l['id'], $item, $kind, $fee, mb_substr($basis, 0, 255)]); return $ref;
}
function need_other(int $t, array $l): void { need(!is_own_customer($t, (int) $GLOBALS['kudixAccount']['id'], (int) $l['customer_id']), 'Staff cannot handle their own loan. Ask a colleague.'); }
function need_branch(array $day, array $l, int $branch): void { need($day['allow_interbranch'] || $branch === (int) $l['branch_id'], 'Your institution allows transactions only at the loan\'s own branch.'); }
/** The savings account that pays or receives, locked. It must belong to the borrower. */
function loan_savings(int $t, array $accounts, int $id, array $l): array { $a = $accounts[$id] ?? null; need($a !== null && (int) $a['customer_id'] === (int) $l['customer_id'], 'Choose a savings account of the same customer.'); need(empty($a['product']['is_guarantee_fund']), 'The guaranteed fund is not a savings account. Use "Pay from the guaranteed fund" instead.'); return $a; }

/** Upfront fees that have not been paid. */
function upfront_due(int $t, array $l): array { return array_values(array_filter($l['terms']['fees'], static fn($f) => $f['when'] === 'upfront' && one("SELECT id FROM loan_charges WHERE tenant_id = ? AND loan_id = ? AND fee_definition_id = ? AND status = 'posted' AND reversal_of_id IS NULL LIMIT 1", [$t, $l['id'], $f['id']]) === null)); }
/** What still stops a loan from being paid out. */
function disbursement_gaps(int $t, array $l): array
{
    $g = []; $app = (int) $l['loan_application_id']; $c = $l['customer']; if ($c['status'] !== 'active') { $g[] = 'The customer is not active.'; } if ($c['kyc_status'] !== 'approved') { $g[] = 'The customer\'s KYC is not approved.'; }
    $has = loan_places($t, [(int) $l['customer_id']], $app)[(int) $l['customer_id']] ?? []; if (count($has) >= LOANS_AT_ONCE) { $g[] = loan_limit_text($has); }
    $n = (int) q("SELECT COUNT(*) FROM loan_guarantors WHERE tenant_id = ? AND loan_application_id = ? AND status = 'verified'", [$t, $app])->fetchColumn(); if ($n < (int) $l['terms']['min_guarantors']) { $g[] = 'Verified guarantors: ' . $n . ' of ' . $l['terms']['min_guarantors'] . '.'; }
    $gf = (string) q('SELECT gf_required FROM loan_applications WHERE tenant_id = ? AND id = ?', [$t, $app])->fetchColumn(); $has = gf_hold($t, $app)['amount'] ?? '0'; if (bccomp($has, $gf, 4) < 0) { $g[] = 'Guaranteed fund held: ' . money($has, $l['currency']) . ' of ' . money($gf, $l['currency']) . '.'; }
    $f = one('SELECT COALESCE(g.fee_required, IF(g.id IS NULL, a.fee_required, NULL)) AS needed, COALESCE(g.fee_used, a.fee_used) AS used FROM loan_applications a LEFT JOIN group_loans g ON g.tenant_id = a.tenant_id AND g.id = a.group_loan_id WHERE a.tenant_id = ? AND a.id = ?', [$t, $app]); if ($f['needed'] !== null && (bccomp($f['used'], $f['needed'], 4) < 0 || (function_exists('gf_only') && gf_only() && bccomp($f['used'], '0', 4) === 0))) { $g[] = 'The processing and application fee has not been paid.'; }
    if ($l['terms']['collateral_required'] && one("SELECT id FROM loan_collateral WHERE tenant_id = ? AND loan_application_id = ? AND status = 'held' LIMIT 1", [$t, $app]) === null) { $g[] = 'No collateral is held yet.'; } foreach (upfront_due($t, $l) as $f) { $g[] = $f['name'] . ' of ' . money($f['amount'], $l['currency']) . ' has not been paid.'; }
    return $g;
}
/** Takes a fee that must be paid before the loan. $from: till for cash, or a savings account ID. */
function pay_upfront(int $t, array $day, int $id, int $feeId, ?array $till, ?int $savings, int $branch): string
{
    $accounts = $savings === null ? [] : lock_accounts($t, [$savings]); $l = lock_loan($t, $id); need_other($t, $l); need_branch($day, $l, $branch); need($l['status'] === 'pending_disbursement', 'This loan is no longer waiting to be paid out.'); $f = array_column(upfront_due($t, $l), null, 'id')[$feeId] ?? null; need($f !== null, 'That fee has already been paid.'); $date = $day['business_date'];
    if ($savings !== null) { $a = loan_savings($t, $accounts, $savings, $l); need($a['status'] === 'active' && bccomp(available($a), $f['amount'], 4) >= 0, 'The savings account does not have enough available.'); $ref = post_receipt($t, $day, $accounts, [[$savings, 'fee', 'debit', $f['amount'], ['id' => $f['id'], 'name' => $f['name'] . ', loan ' . $l['loan_number'], 'gl' => $f['gl'] ?? gl_account($t, 'loan.fee_income', $date, (int) $l['branch_id'], (int) $l['loan_product_id'])]]], null, ['prefix' => 'LF', 'branch' => $branch]); $j = (int) q('SELECT journal_entry_id FROM savings_transactions WHERE tenant_id = ? AND reference = ?', [$t, $ref])->fetchColumn(); }
    else {
        $ref = tenant_number($t, 'receipt_lf', 'LF-'); $lines = loan_lines($t, $l, $date, [['fee_income', neg($f['amount']), $f['gl'] === null ? null : (int) $f['gl']]]); $lines[] = [(int) $till['cash']['branch_id'], (int) $till['cash']['gl_account_id'], $f['amount'], (int) $l['customer_id'], 'cash_account', (int) $till['cash']['id']];
        $j = post_journal($t, ['branch' => $branch, 'date' => $date, 'currency' => $l['currency'], 'source' => 'loan', 'reference' => $ref, 'description' => $f['name'] . ' ' . loan_label($l)], $lines); move_cash($t, $till['cash'], $till['session'], 'in', $f['amount'], ['journal' => $j, 'date' => $date, 'type' => 'loan_fee', 'source' => 'loan', 'reference' => $ref, 'customer' => (int) $l['customer_id']]);
    }
    add_charge($t, $l, $ref, $date, $j, $f['kind'], $f['amount'], $f['name'], $f['id']); audit('loan.fee_paid', 'success', ['branch_id' => $l['branch_id'], 'target_type' => 'loan', 'target_id' => $id, 'after' => ['receipt' => $ref, 'fee' => $f['name'], 'amount' => $f['amount']]]);
    tell_customer($t, 'loan.fee', (int) $l['customer_id'], ['amount' => money($f['amount'], $l['currency']), 'loan' => $l['loan_number'], 'receipt' => $ref], $ref); return $ref;
}
/** Pays out an approved loan and writes its schedule. $r: method, savings, note, first, bank (account ID), received and received_id (who took the money and the ID they showed). $till without a session is a vault. */
function disburse_loan(int $t, array $day, int $id, array $r, ?array $till, int $branch): string
{
    $accounts = $r['method'] === 'savings' ? lock_accounts($t, [(int) $r['savings']]) : []; $l = lock_loan($t, $id); $x = $l['terms']; $me = (int) $GLOBALS['kudixAccount']['id']; $date = $day['business_date']; $dec = (int) $day['currency_decimals'];
    need($l['status'] === 'pending_disbursement', 'This loan has already been paid out or cancelled.'); branch_limit($t, (int) $l['branch_id'], 'loan', $l['principal_amount'], $l['currency']); need($r['method'] === 'provider' || one("SELECT id FROM payment_transactions WHERE tenant_id = ? AND loan_id = ? AND purpose = 'loan_disbursement' AND (status IN ('initiated','pending','disputed') OR (status = 'successful' AND posted_at IS NULL)) LIMIT 1", [$t, $id]) === null, 'A mobile money or bank payout for this loan is already on its way. See Payments.'); need_other($t, $l); need_branch($day, $l, $branch); $app = one('SELECT * FROM loan_applications WHERE tenant_id = ? AND id = ?', [$t, $l['loan_application_id']]); $gaps = disbursement_gaps($t, $l); need($gaps === [], implode(' ', $gaps)); $from = null; $who = one('SELECT id_type, id_number FROM customer_individuals WHERE tenant_id = ? AND customer_id = ?', [$t, $l['customer_id']]); $shown = ($r['received_id'] ?? '') ?: ($who === null || $who['id_number'] === null ? null : mb_substr($who['id_type'] . ' ' . $who['id_number'], 0, 100));
    $last = q("SELECT decided_by FROM loan_approvals WHERE tenant_id = ? AND loan_application_id = ? AND decision = 'approved' ORDER BY id DESC LIMIT 1", [$t, $app['id']])->fetchColumn(); $own = second_person($day, $me === (int) $last || ($me === (int) $app['created_by'] && policy($t, 'loan.payout_by_applicant', $date) !== '1') ? $me : 0, $l['principal_amount'], 'Someone other than the person who applied or approved must pay out the loan.');
    $term = (int) $l['term_count']; $usual = first_due($x, $date, $term); $first = $r['first'] ?: (($app['first_repayment_on'] ?? '') > $date ? $app['first_repayment_on'] : $usual); need(parse_date($first) !== null && $first > $date && ($first === $app['first_repayment_on'] || abs(days_between($usual, $first)) <= 15), 'The first instalment can be at most 15 days before or after ' . show_date($usual) . ', and must be after today.');
    $principal = $l['principal_amount']; $taken = fees_total($x, 'deduct_at_disbursement'); $spread = fees_total($x, 'spread_over_instalments'); $net = bcsub($principal, $taken, 4); need(bccomp($net, '0', 4) > 0, 'The fees are as large as the loan.'); $parts = [['principal', $principal, null], ['fee', $spread, null]];
    foreach ($x['fees'] as $f) { if (in_array($f['when'], ['deduct_at_disbursement', 'spread_over_instalments'], true)) { $parts[] = ['fee_income', neg($f['amount']), $f['gl'] === null ? null : (int) $f['gl']]; } } $lines = loan_lines($t, $l, $date, $parts);
    if ($r['method'] === 'savings') { $a = loan_savings($t, $accounts, (int) $r['savings'], $l); need($a['status'] === 'active', 'The savings account is ' . $a['status'] . '.'); need(closing_request($t, (int) $a['id']) === null, 'That savings account is being closed.'); $ref = post_receipt($t, $day, $accounts, [[(int) $a['id'], 'loan_disbursement', 'credit', $net, null]], null, ['prefix' => 'LD', 'branch' => $branch, 'notes' => 'Loan ' . $l['loan_number'], 'lines' => $lines]); $j = (int) q('SELECT journal_entry_id FROM savings_transactions WHERE tenant_id = ? AND reference = ?', [$t, $ref])->fetchColumn(); }
    else {
        $ref = tenant_number($t, 'receipt_ld', 'LD-'); $b = (int) $l['branch_id'];
        if ($r['method'] === 'cash') { need($till !== null, no_till()); need($till['teller'] !== null || ((int) $till['cash']['branch_id'] === $b && $till['cash']['cash_type'] === 'vault'), 'Pay from the vault of the branch of the loan.'); need($till['teller'] === null || bccomp($net, $till['teller']['withdrawal_limit'], 4) <= 0, 'This is above your cash limit of ' . money($till['teller']['withdrawal_limit'] ?? '0', $l['currency']) . '. Pay into savings or by bank instead.'); $lines[] = [(int) $till['cash']['branch_id'], (int) $till['cash']['gl_account_id'], neg($net), (int) $l['customer_id'], 'cash_account', (int) $till['cash']['id']]; }
        elseif ($r['method'] === 'provider') { need(bccomp($net, $r['net'], 4) === 0, 'The fees of this loan changed after the money was sent. Ask your accountant.'); $lines = [...$lines, ...$r['lines']]; }
        else { need($r['method'] === 'bank', 'Choose how to pay out.'); need($r['note'] !== '', 'Enter the bank transfer reference.'); $gl = ($r['bank'] ?? 0) > 0 ? null : gl_account($t, 'bank.default', $date, $b); $from = one('SELECT * FROM bank_accounts WHERE tenant_id = ? AND ' . ($gl === null ? 'id' : 'gl_account_id') . ' = ? AND is_active = 1 ORDER BY id LIMIT 1', [$t, $gl ?? (int) $r['bank']]); need($gl !== null || ($from !== null && in_array((int) $from['branch_id'], [0, $b], true) && $from['currency'] === $l['currency']), 'Choose a bank account of the institution.'); $lines[] = [$b, $gl ?? (int) $from['gl_account_id'], neg($net), (int) $l['customer_id'], null, null]; }
        $j = post_journal($t, ['branch' => $branch, 'date' => $date, 'currency' => $l['currency'], 'source' => 'loan', 'reference' => $ref, 'description' => 'Loan paid out ' . loan_label($l)], $lines); if ($r['method'] === 'cash') { move_cash($t, $till['cash'], $till['session'], 'out', $net, ['journal' => $j, 'date' => $date, 'type' => 'loan_disbursement', 'source' => 'loan', 'reference' => $ref, 'customer' => (int) $l['customer_id']]); }
    }
    q("INSERT INTO loan_disbursements (tenant_id, branch_id, reference, txn_date, currency, amount, status, journal_entry_id, created_by, approved_by, approved_at, posted_by, notes, loan_id, method, fees_deducted, net_amount, savings_account_id, teller_session_id, cash_account_id, bank_account_id, bank_reference, officer_user_id, received_by, received_id) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [$t, $l['branch_id'], $ref, $date, $l['currency'], $principal, $j, $me, $last ?: null, $app['decided_at'], $me, $r['note'] ?: null, $id, $r['store'] ?? $r['method'], $taken, $net, $r['method'] === 'savings' ? (int) $r['savings'] : null, $r['method'] === 'cash' ? $till['session']['id'] ?? null : null, $r['method'] === 'cash' ? $till['cash']['id'] : null, $from['id'] ?? null, $r['method'] === 'bank' ? $r['note'] : null, $l['officer_user_id'], ($r['received'] ?? '') ?: $l['customer']['display_name'], $shown]);
    $n = 0; foreach ($x['fees'] as $f) { if (in_array($f['when'], ['deduct_at_disbursement', 'spread_over_instalments'], true)) { add_charge($t, $l, $ref . '-F' . ++$n, $date, $j, $f['kind'], $f['amount'], $f['name'] . ', ' . lcfirst(LOAN_FEE_WHEN[$f['when']]), $f['id']); } }
    $items = loan_plan($x, $principal, $term, $first, $spread, $dec); save_schedule($t, $id, 'original', $items); q("UPDATE loans SET status = 'active', disbursed_on = ?, first_due_on = ?, matures_on = ?, accrued_interest = 0 WHERE tenant_id = ? AND id = ?", [$date, $items[0]['due'], $items[array_key_last($items)]['due'], $t, $id]); q("UPDATE loan_applications SET status = 'disbursed' WHERE tenant_id = ? AND id = ?", [$t, $app['id']]); refresh_loan($t, $id, $date);
    audit('loan.disbursed', 'success', ['branch_id' => $l['branch_id'], 'target_type' => 'loan', 'target_id' => $id, 'after' => ['receipt' => $ref, 'amount' => $principal, 'fees_deducted' => $taken, 'method' => $r['method'], 'journal' => $j, 'own_entry' => $own]]);
    tell_customer($t, 'loan.disbursed', (int) $l['customer_id'], ['amount' => money($principal, $l['currency']), 'loan' => $l['loan_number'], 'first_due' => show_date($items[0]['due'])], $ref);
    return $ref;
}

/** What it costs to pay the loan off on a date. */
function settlement(array $l, string $date, int $dec): array
{
    $p = loan_position($l, $date); $e = earned_unpaid($l, $date, $dec); if (bccomp($e, '0', 4) < 0) { $e = '0'; } if (bccomp($e, $p['interest'], 4) > 0) { $e = $p['interest']; } $rule = $l['terms']['early_settlement_rule'];
    $i = match ($rule) { 'full_interest' => $p['interest'], 'rebate' => bcsub($p['interest'], money_round(bcdiv(bcmul(bcsub($p['interest'], $e, 4), (string) $l['terms']['rebate_percent'], 12), '100', 12), $dec), 4), default => $e };
    return ['principal' => $p['principal'], 'interest' => bcadd($i, '0', 4), 'fee' => $p['fee'], 'penalty' => $p['penalty'], 'saved' => bcsub($p['interest'], $i, 4), 'total' => bcadd(bcadd($p['principal'], $i, 4), bcadd($p['fee'], $p['penalty'], 4), 4)];
}
/** Splits a payment over instalments in the loan's own order. What is due comes first, then later instalments, earliest first. */
function allocate_payment(array $l, string $amount, string $date): array
{
    $order = array_values(array_intersect(explode(',', (string) $l['terms']['allocation_order']), array_keys(LOAN_PARTS))) ?: array_keys(LOAN_PARTS); $r = []; $left = $amount; $items = array_column($l['items'], null, 'id');
    $put = static function (int $i, string $part) use (&$r, &$left, $items): void { $n = item_left($items[$i], $part); $n = bccomp($n, $left, 4) > 0 ? $left : $n; if (bccomp($n, '0', 4) > 0) { $r[] = [$i, $part, $n]; $left = bcsub($left, $n, 4); } };
    $due = array_keys(array_filter($items, static fn($i) => $i['due_date'] <= $date)); $later = array_keys(array_filter($items, static fn($i) => $i['due_date'] > $date));
    if ($l['terms']['allocation_strategy'] === 'component') { foreach ($order as $part) { foreach ($due as $i) { $put($i, $part); } } } else { foreach ($due as $i) { foreach ($order as $part) { $put($i, $part); } } }
    foreach ($later as $i) { foreach ($order as $part) { $put($i, $part); } }
    return $r;
}
/** Records a repayment. $r: loan, amount, method (cash, savings, bank, gf, provider, transfer), savings, signers, settle, note, and for a provider or a transfer the journal lines of their side with the way to store it. Returns the receipt number. */
function post_repayment(int $t, array $day, array $r, ?array $till, int $branch, int $maker, ?int $request): string
{
    // The guaranteed fund account is locked before the loan, because a loan that is paid lets its guaranteed fund go.
    $gf = gf_account($t, (int) q('SELECT customer_id FROM loans WHERE tenant_id = ? AND id = ?', [$t, (int) $r['loan']])->fetchColumn()); if ($r['method'] === 'gf') { need($gf !== null && ($request !== null || gf_approver((int) q('SELECT branch_id FROM loans WHERE tenant_id = ? AND id = ?', [$t, (int) $r['loan']])->fetchColumn())), 'Paying a loan from the guaranteed fund needs the approval of the General Manager first.'); $r['savings'] = (int) $gf['id']; }
    $accounts = in_array($r['method'], ['savings', 'gf'], true) || $gf !== null ? lock_accounts($t, array_filter([in_array($r['method'], ['savings', 'gf'], true) ? (int) $r['savings'] : 0, (int) ($gf['id'] ?? 0)])) : []; $l = lock_loan($t, (int) $r['loan']); $id = (int) $l['id']; $date = $day['business_date']; $dec = (int) $day['currency_decimals']; $amount = $r['amount']; $me = (int) $GLOBALS['kudixAccount']['id']; $cur = $l['currency'];
    need_other($t, $l); need(!is_own_customer($t, $maker, (int) $l['customer_id']), 'Staff cannot handle their own loan. Ask a colleague.'); need_branch($day, $l, $branch); $recovery = $l['status'] === 'written_off'; need($recovery || in_array($l['status'], LOAN_LIVE, true), 'This loan is ' . str_replace('_', ' ', $l['status']) . '.'); $settle = !empty($r['settle']); $sum = array_fill_keys(array_keys(LOAN_PARTS), '0'); $split = []; $parts = []; $held = $l['accrued_interest'];
    if ($recovery) { need(!$settle, 'This loan was written off.'); $left = written_off_left($t, $id); need(bccomp($amount, $left, 4) <= 0, 'Only ' . money($left, $cur) . ' is left to recover.'); $type = 'recovery'; $sum['principal'] = $amount; $parts[] = ['recovery', neg($amount), null]; }
    else {
        $p = loan_position($l, $date); $type = bccomp($amount, $p['due'], 4) < 0 ? 'partial' : (bccomp($amount, $p['due'], 4) > 0 ? 'advance' : 'regular');
        if ($settle) {
            $s = settlement($l, $date, $dec); need(bccomp($amount, $s['total'], 4) === 0, 'Paying this loan off today costs ' . money($s['total'], $cur) . '. Check the amount again.'); $type = 'early_settlement';
            save_schedule($t, $id, 'prepayment', [], ['no' => 0, 'due' => $date, 'opening' => $s['principal'], 'principal' => $s['principal'], 'interest' => $s['interest'], 'fees' => $s['fee'], 'penalty' => $s['penalty']]); $l = open_loan($t, $l);
        } else { need(bccomp($amount, $p['total'], 4) <= 0, 'The customer owes ' . money($p['total'], $cur) . ' in all. Enter that or less.'); }
        $split = allocate_payment($l, $amount, $date); foreach ($split as [$i, $part, $n]) { $sum[$part] = bcadd($sum[$part], $n, 4); } $closes = $settle || bccomp($amount, $p['total'], 4) === 0;
        // Interest clears what the ledger holds. For a cash-basis or suspended loan, the rest is income now.
        $toHeld = $sum['interest']; if ($l['terms']['income_recognition'] === 'cash') { $toHeld = '0'; } elseif ($l['accrual_suspended']) { $h = bccomp($held, '0', 4) > 0 ? bcadd($held, '0', 4) : '0'; $toHeld = bccomp($h, $toHeld, 4) < 0 ? $h : $toHeld; }
        $held = bcsub($held, $toHeld, 4); $extra = bcsub($sum['interest'], $toHeld, 4); $fix = $closes ? $held : '0'; $held = bcsub($held, $fix, 4);
        $parts = [['principal', neg($sum['principal']), null], ['interest', neg(bcadd($toHeld, $fix, 4)), null], ['interest_income', bcsub($fix, $extra, 4), null], ['fee', neg($sum['fee']), null], ['penalty', neg($sum['penalty']), null]];
    }
    if ($request !== null) { request_done($t, $request); } $approver = $request === null ? null : approver_of($t, $request); $lines = loan_lines($t, $l, $date, $parts);
    if ($r['method'] === 'gf') {
        $a = $accounts[(int) $r['savings']]; $app = (int) $l['loan_application_id']; $can = gf_usable($t, $a, $app); need(bccomp($can, $amount, 4) >= 0, 'The guaranteed fund can pay ' . money($can, $cur) . ' for this loan.'); $kept = gf_hold($t, $app)['amount'] ?? '0';
        hold_gf($t, $app, (int) $l['customer_id'], bccomp($kept, $amount, 4) > 0 ? bcsub($kept, $amount, 4) : '0', 'Used for loan ' . $l['loan_number'], 'consumed');
        $ref = post_receipt($t, $day, $accounts, [[(int) $a['id'], 'loan_repayment', 'debit', $amount, null]], null, ['prefix' => 'LR', 'branch' => $branch, 'notes' => 'Guaranteed fund used for loan ' . $l['loan_number'], 'maker' => $maker, 'approver' => $approver, 'lines' => $lines, 'gf' => true]); $j = (int) q('SELECT journal_entry_id FROM savings_transactions WHERE tenant_id = ? AND reference = ?', [$t, $ref])->fetchColumn();
    } elseif ($r['method'] === 'savings') {
        $a = loan_savings($t, $accounts, (int) $r['savings'], $l); need($a['status'] === 'active', 'The savings account is ' . $a['status'] . '.'); need(closing_request($t, (int) $a['id']) === null, 'That savings account is being closed.'); $signed = check_signers($t, $a, $r['signers'] ?? []); need(bccomp(available($a), $amount, 4) >= 0, 'The savings account has ' . money(available($a), $cur) . ' available.');
        $ref = post_receipt($t, $day, $accounts, [[(int) $a['id'], 'loan_repayment', 'debit', $amount, null]], null, ['prefix' => 'LR', 'branch' => $branch, 'notes' => 'Loan ' . $l['loan_number'] . ($signed !== '' ? '. ' . $signed : ''), 'maker' => $maker, 'approver' => $approver, 'lines' => $lines]); $j = (int) q('SELECT journal_entry_id FROM savings_transactions WHERE tenant_id = ? AND reference = ?', [$t, $ref])->fetchColumn();
    } else {
        $ref = tenant_number($t, 'receipt_lr', 'LR-'); if ($r['method'] === 'cash') { need($till !== null, no_till()); $lines[] = [(int) $till['cash']['branch_id'], (int) $till['cash']['gl_account_id'], $amount, (int) $l['customer_id'], 'cash_account', (int) $till['cash']['id']]; } elseif (in_array($r['method'], ['provider', 'transfer'], true)) { $lines = [...$lines, ...$r['lines']]; } else { $lines[] = [(int) $l['branch_id'], gl_account($t, 'bank.default', $date, (int) $l['branch_id']), $amount, (int) $l['customer_id'], null, null]; }
        $j = post_journal($t, ['branch' => $branch, 'date' => $date, 'currency' => $cur, 'source' => 'loan', 'reference' => $ref, 'description' => 'Loan repayment ' . loan_label($l)], $lines); if ($r['method'] === 'cash') { move_cash($t, $till['cash'], $till['session'], 'in', $amount, ['journal' => $j, 'date' => $date, 'type' => 'loan_repayment', 'source' => 'loan', 'reference' => $ref, 'customer' => (int) $l['customer_id'], 'maker' => $maker, 'approver' => $approver]); }
    }
    q("INSERT INTO loan_repayments (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, created_by, approved_by, approved_at, posted_by, notes, loan_id, repayment_type, method, principal_amount, interest_amount, fees_amount, penalty_amount, savings_account_id, teller_session_id) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [$t, $l['branch_id'], $ref, $date, $cur, $amount, $r['store'] ?? 'branch', $j, $maker, $approver, $approver === null ? null : gmdate('Y-m-d H:i:s'), $me, ($r['note'] ?? '') ?: null, $id, $type, $r['store'] ?? $r['method'], $sum['principal'], $sum['interest'], $sum['fee'], $sum['penalty'], in_array($r['method'], ['savings', 'gf'], true) ? (int) $r['savings'] : null, $r['method'] === 'cash' ? $till['session']['id'] : null]); $pid = (int) $GLOBALS['db']->lastInsertId();
    foreach ($split as [$i, $part, $n]) { q('INSERT INTO loan_repayment_allocations (tenant_id, loan_repayment_id, loan_schedule_item_id, component, amount) VALUES (?,?,?,?,?)', [$t, $pid, $i, $part, $n]); $c = LOAN_COLUMNS[$part] . '_paid'; q("UPDATE loan_schedule_items SET $c = $c + ? WHERE tenant_id = ? AND id = ?", [$n, $t, $i]); }
    if (!$recovery) { q('UPDATE loans SET accrued_interest = ? WHERE tenant_id = ? AND id = ?', [$held, $t, $id]); refresh_loan($t, $id, $date); } elseif (bccomp(written_off_left($t, $id), '0', 4) === 0) { release_gf($t, (int) $l['loan_application_id'], (int) $l['customer_id'], 'Loan ' . $l['loan_number'] . ' is recovered'); }
    tell_customer($t, 'loan.repaid', (int) $l['customer_id'], static fn() => ['amount' => money($amount, $cur), 'loan' => $l['loan_number'], 'receipt' => $ref, 'balance' => money($recovery ? written_off_left($t, $id) : loan_position(lock_loan($t, $id), $date)['total'], $cur)], $ref);
    if (!$recovery && one("SELECT id FROM loans WHERE tenant_id = ? AND id = ? AND status = 'closed'", [$t, $id]) !== null) { tell_customer($t, 'loan.finished', (int) $l['customer_id'], ['loan' => $l['loan_number']], $ref); }
    audit('loan.repaid', 'success', ['branch_id' => $l['branch_id'], 'target_type' => 'loan', 'target_id' => $id, 'after' => ['receipt' => $ref, 'amount' => $amount, 'type' => $type, 'method' => $r['method'], 'journal' => $j] + $sum]); return $ref;
}
/** Written-off money that has not been recovered. */
function written_off_left(int $t, int $loan): string { return (string) q("SELECT (SELECT COALESCE(SUM(amount),0) FROM loan_write_offs WHERE tenant_id = ? AND loan_id = ? AND status = 'posted') - (SELECT COALESCE(SUM(amount),0) FROM loan_repayments WHERE tenant_id = ? AND loan_id = ? AND repayment_type = 'recovery' AND status = 'posted' AND reversal_of_id IS NULL)", [$t, $loan, $t, $loan])->fetchColumn(); }

/** Adds a fee to a running loan. It falls due with the next unpaid instalment. */
function charge_loan(int $t, array $day, int $id, string $name, string $amount, int $maker, int $approver): string
{
    $l = lock_loan($t, $id); need_other($t, $l); need(in_array($l['status'], LOAN_LIVE, true), 'This loan is not running.'); $date = $day['business_date']; $item = null; foreach ($l['items'] as $i) { if (bccomp(item_owed($i), '0', 4) > 0) { $item = $i; if ($i['due_date'] >= $date) { break; } } }
    $ref = tenant_number($t, 'receipt_lf', 'LF-'); $j = post_journal($t, ['branch' => (int) $l['branch_id'], 'date' => $date, 'currency' => $l['currency'], 'source' => 'loan', 'reference' => $ref, 'description' => $name . ' ' . loan_label($l)], loan_lines($t, $l, $date, [['fee', $amount, null], ['fee_income', neg($amount), null]]));
    q('UPDATE loan_schedule_items SET fees_due = fees_due + ? WHERE tenant_id = ? AND id = ?', [$amount, $t, $item['id']]); add_charge($t, $l, $ref, $date, $j, 'fee', $amount, $name, null, (int) $item['id'], $maker, $approver); refresh_loan($t, $id, $date); audit('loan.charged', 'success', ['branch_id' => $l['branch_id'], 'target_type' => 'loan', 'target_id' => $id, 'after' => ['receipt' => $ref, 'name' => $name, 'amount' => $amount]]);
    tell_customer($t, 'loan.charged', (int) $l['customer_id'], ['amount' => money($amount, $l['currency']), 'loan' => $l['loan_number'], 'reason' => $name], $ref); return $ref;
}
/** Daily interest for every running loan on one date. The ledger receives one line for each branch and product. */
function accrue_loans(int $t, array $day, string $date): int
{
    $dec = (int) $day['currency_decimals']; $next = plus_days($date, 1); $sum = []; $rows = []; $n = 0;
    foreach (running_loans($t) as $l) {
        if ($l['terms']['income_recognition'] === 'cash') { continue; } $n++; $now = earned_unpaid($l, $next, $dec);
        if ($l['accrual_suspended']) { $rows[] = [$l, bcsub($now, earned_unpaid($l, $date, $dec), 4), 1]; continue; }
        $add = bcsub($now, $l['accrued_interest'], 4); if (bccomp($add, '0', 4) <= 0) { continue; } $rows[] = [$l, $add, 0]; $k = $l['branch_id'] . ':' . $l['loan_product_id']; $sum[$k] = bcadd($sum[$k] ?? '0', $add, 4);
    }
    $lines = []; foreach ($sum as $k => $v) { [$b, $p] = array_map('intval', explode(':', $k)); $lines[] = [$b, gl_account($t, 'loan.interest_receivable', $date, $b, $p), $v, null, 'loan_interest', null]; $lines[] = [$b, gl_account($t, 'loan.interest_income', $date, $b, $p), neg($v), null, null, null]; }
    $j = $lines === [] ? null : post_journal($t, ['branch' => (int) q('SELECT id FROM branches WHERE tenant_id = ? ORDER BY is_head_office DESC, id LIMIT 1', [$t])->fetchColumn(), 'date' => $date, 'currency' => $day['currency'], 'source' => 'loan_interest', 'reference' => 'LAC-' . str_replace('-', '', $date), 'description' => 'Loan interest earned on ' . $date], $lines);
    foreach (array_chunk($rows, 250) as $part) { $v = []; foreach ($part as [$l, $x, $off]) { array_push($v, $t, $l['id'], $date, $l['principal_outstanding'], $l['interest_rate'], $x, $off, $off ? null : $j); } q('INSERT INTO loan_interest_accruals (tenant_id, loan_id, accrual_date, principal_used, rate_used, amount, is_suspended, journal_entry_id) VALUES ' . implode(',', array_fill(0, count($part), '(?,?,?,?,?,?,?,?)')), $v); }
    if ($j !== null) { q('UPDATE loans l JOIN loan_interest_accruals i ON i.tenant_id = l.tenant_id AND i.loan_id = l.id AND i.accrual_date = ? AND i.is_suspended = 0 SET l.accrued_interest = l.accrued_interest + i.amount WHERE l.tenant_id = ?', [$date, $t]); }
    return $n;
}
/** Updates arrears for the next morning and adds penalties. A percentage is charged after the grace days and again every 30 days, up to its cap. */
function age_loans(int $t, array $day, string $date): int
{
    $next = plus_days($date, 1); $dec = (int) $day['currency_decimals']; $n = 0;
    foreach (running_loans($t) as $l) {
        [$status, $held] = save_loan_state($t, $l, $next); if ($l['terms']['penalty_method'] === 'none' || $held || $status !== 'in_arrears') { continue; } $id = (int) $l['id']; $l = lock_loan($t, $id); $x = $l['terms']; $added = '0';
        foreach ($l['items'] as $i) {
            $late = $i['due_date'] < $next ? days_between($i['due_date'], $next) - (int) $x['penalty_grace_days'] : 0; $base = bcadd(item_left($i, 'principal'), item_left($i, 'interest'), 4); if ($late < 1 || bccomp($base, '0', 4) <= 0) { continue; }
            $past = one("SELECT COUNT(*) AS n, COALESCE(SUM(IF(status = 'posted', amount, 0)),0) AS total FROM loan_charges WHERE tenant_id = ? AND loan_schedule_item_id = ? AND charge_type = 'penalty' AND reversal_of_id IS NULL", [$t, $i['id']]); $turn = $x['penalty_method'] === 'fixed' ? 1 : intdiv($late - 1, 30) + 1; if ((int) $past['n'] >= $turn) { continue; }
            if ($x['penalty_method'] === 'fixed') { $v = $x['penalty_amount']; $why = 'Fixed penalty on instalment ' . $i['instalment_no']; }
            else { $v = money_round(bcdiv(bcmul($base, (string) $x['penalty_rate'], 12), '100', 12), $dec); $room = bcsub(money_round(bcdiv(bcmul(bcadd($i['principal_due'], $i['interest_due'], 4), (string) $x['penalty_cap_percent'], 12), '100', 12), $dec), $past['total'], 4); if (bccomp($v, $room, 4) > 0) { $v = $room; } $why = (float) $x['penalty_rate'] . '% of ' . money($base) . ' overdue on instalment ' . $i['instalment_no']; }
            if (bccomp($v, '0', 4) <= 0) { continue; } $ref = tenant_number($t, 'receipt_lp', 'LP-'); $j = post_journal($t, ['branch' => (int) $l['branch_id'], 'date' => $date, 'currency' => $l['currency'], 'source' => 'loan', 'reference' => $ref, 'description' => 'Penalty ' . loan_label($l)], loan_lines($t, $l, $date, [['penalty', $v, null], ['penalty_income', neg($v), null]]));
            q('UPDATE loan_schedule_items SET penalty_due = penalty_due + ? WHERE tenant_id = ? AND id = ?', [$v, $t, $i['id']]); add_charge($t, $l, $ref, $date, $j, 'penalty', bcadd($v, '0', 4), $why, null, (int) $i['id'], null, null, 'system'); $n++; $added = bcadd($added, $v, 4);
        }
        if (bccomp($added, '0', 4) > 0) { refresh_loan($t, $id, $next); tell_customer($t, 'loan.charged', (int) $l['customer_id'], ['amount' => money($added, $l['currency']), 'loan' => $l['loan_number'], 'reason' => 'penalty for late payment'], $l['loan_number'] . ':' . $next); }
    }
    return $n;
}

/** Replaces the rest of the schedule. Principal stays the same. Unpaid earned interest, fees and penalties are due with the first new instalment. $r: type, term, rate, first. */
function restructure_loan(int $t, array $day, int $row, int $approver): void
{
    $r = one("SELECT * FROM loan_restructures WHERE tenant_id = ? AND id = ? AND status = 'pending' FOR UPDATE", [$t, $row]); need($r !== null, 'This change has already been decided.'); $l = lock_loan($t, (int) $r['loan_id']); need_other($t, $l); need(in_array($l['status'], LOAN_LIVE, true), 'This loan is not running.'); $new = json_decode($r['new_terms'], true); $date = $day['business_date']; $dec = (int) $day['currency_decimals'];
    $x = $l['terms']; $x['interest_rate'] = $new['rate']; $x['grace_type'] = 'none'; $x['grace_instalments'] = 0; need($new['first'] > $date, 'The first new instalment date has passed. Ask for the change again.'); $p = loan_position($l, $date); $e = earned_unpaid($l, $date, $dec); if (bccomp($e, '0', 4) < 0) { $e = '0'; } if (bccomp($p['principal'], '0', 4) === 0) { throw new DomainException('No principal is left to reschedule.'); }
    $items = loan_plan($x, $p['principal'], (int) $new['term'], $new['first'], '0', $dec); $carry = bccomp(bcadd($e, bcadd($p['fee'], $p['penalty'], 4), 4), '0', 4) > 0 ? ['no' => 0, 'due' => $new['first'], 'opening' => $p['principal'], 'principal' => '0', 'interest' => $e, 'fees' => $p['fee'], 'penalty' => $p['penalty']] : null; $old = (int) $l['schedule']['id']; $id = save_schedule($t, (int) $l['id'], $r['restructure_type'], $items, $carry);
    q("UPDATE loan_restructures SET status = 'applied', approved_by = ?, applied_at = UTC_TIMESTAMP(), effective_date = ?, old_schedule_id = ?, new_schedule_id = ? WHERE tenant_id = ? AND id = ?", [$approver, $date, $old, $id, $t, $row]); q('UPDATE loans SET terms_snapshot = ?, interest_rate = ?, term_count = ?, matures_on = ? WHERE tenant_id = ? AND id = ?', [json_encode($x, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE), $new['rate'], $new['term'], $items[array_key_last($items)]['due'], $t, $l['id']]);
    refresh_loan($t, (int) $l['id'], $date); audit('loan.' . $r['restructure_type'] . 'd', 'success', ['branch_id' => $l['branch_id'], 'target_type' => 'loan', 'target_id' => $l['id'], 'reason' => $r['reason'], 'before' => ['term' => $l['term_count'], 'rate' => $l['interest_rate'], 'matures_on' => $l['matures_on']], 'after' => $new]);
    tell_customer($t, 'loan.changed', (int) $l['customer_id'], ['loan' => $l['loan_number'], 'due' => show_date($items[0]['due']), 'end' => show_date($items[array_key_last($items)]['due'])], "change:$row");
}
/** Removes a bad loan from the books against the loss allowance. The customer still owes it. */
function write_off_loan(int $t, array $day, int $id, string $why, int $maker, int $approver): string
{
    $l = lock_loan($t, $id); need_other($t, $l); need(in_array($l['status'], LOAN_LIVE, true), 'This loan is not running.'); $date = $day['business_date']; $i = bccomp($l['accrued_interest'], '0', 4) > 0 ? bcadd($l['accrued_interest'], '0', 4) : '0'; $sum = bcadd(bcadd($l['principal_outstanding'], $i, 4), bcadd($l['fees_outstanding'], $l['penalty_outstanding'], 4), 4);
    $ref = tenant_number($t, 'receipt_lw', 'LW-'); $fix = bcsub($l['accrued_interest'], $i, 4); $j = post_journal($t, ['branch' => (int) $l['branch_id'], 'date' => $date, 'currency' => $l['currency'], 'source' => 'loan', 'reference' => $ref, 'description' => 'Loan written off ' . loan_label($l)], loan_lines($t, $l, $date, [['allowance', $sum, null], ['principal', neg($l['principal_outstanding']), null], ['interest', neg(bcadd($i, $fix, 4)), null], ['interest_income', $fix, null], ['fee', neg($l['fees_outstanding']), null], ['penalty', neg($l['penalty_outstanding']), null]]));
    q("INSERT INTO loan_write_offs (tenant_id, branch_id, reference, txn_date, currency, amount, status, journal_entry_id, created_by, approved_by, approved_at, posted_by, loan_id, principal_amount, interest_amount, fees_amount, penalty_amount, justification) VALUES (?,?,?,?,?,?, 'posted', ?,?,?, UTC_TIMESTAMP(), ?,?,?,?,?,?,?)", [$t, $l['branch_id'], $ref, $date, $l['currency'], $sum, $j, $maker, $approver, $approver, $id, $l['principal_outstanding'], $i, $l['fees_outstanding'], $l['penalty_outstanding'], mb_substr($why, 0, 500)]);
    q("UPDATE loans SET status = 'written_off', closed_on = ?, principal_outstanding = 0, interest_outstanding = 0, fees_outstanding = 0, penalty_outstanding = 0, accrued_interest = 0, arrears_amount = 0 WHERE tenant_id = ? AND id = ?", [$date, $t, $id]); audit('loan.written_off', 'success', ['branch_id' => $l['branch_id'], 'target_type' => 'loan', 'target_id' => $id, 'reason' => $why, 'after' => ['receipt' => $ref, 'amount' => $sum, 'journal' => $j]]); return $ref;
}

/** Reverses the journal, cash and savings entries of a loan receipt. Returns [new reference, journal ID]. */
function undo_receipt(int $t, array $day, array $row, string $reason, int $maker, ?int $approver): array
{
    $ref = $row['reference']; need(!empty($GLOBALS['paymentReversal']) || one('SELECT id FROM payment_transactions WHERE tenant_id = ? AND journal_entry_id = ?', [$t, $row['journal_entry_id']]) === null, 'This came through a payment provider. Take it back from its page under Payments.'); if (one('SELECT id FROM savings_transactions WHERE tenant_id = ? AND transfer_group = ? LIMIT 1', [$t, $ref]) !== null) { $new = reverse_receipt($t, $day, $ref, $reason, $maker, $approver, true); return [$new, (int) q('SELECT journal_entry_id FROM savings_transactions WHERE tenant_id = ? AND reference = ?', [$t, $new])->fetchColumn()]; }
    $c = one("SELECT * FROM cash_transactions WHERE tenant_id = ? AND source_type = 'loan' AND source_reference = ?", [$t, $ref]); $cash = $s = null; if ($c !== null) { [$cash, $s] = cash_of_entry($t, $day, $c, str_starts_with($ref, 'LF-') ? 'fee' : 'loan'); }
    $new = tenant_number($t, 'receipt_rv', 'RV-'); $j = reverse_journal($t, (int) $row['journal_entry_id'], $day['business_date'], $new, $reason); if ($c !== null) { move_cash($t, $cash, $s, $c['direction'] === 'in' ? 'out' : 'in', $c['amount'], ['journal' => $j, 'date' => $day['business_date'], 'type' => $c['txn_type'], 'source' => 'loan', 'reference' => $new, 'customer' => $c['customer_id'], 'maker' => $maker, 'approver' => $approver, 'reversal_of' => (int) $c['id'], 'reason' => $reason]); } return [$new, $j];
}
/** Takes a receipt out of its account without any cash: the money goes to a clearing account, from where the right account receives it. Returns [new reference, journal ID]. */
function clear_receipt(int $t, array $day, array $row, string $reason, int $clearing): array
{
    $j = one('SELECT * FROM journal_entries WHERE tenant_id = ? AND id = ?', [$t, $row['journal_entry_id']]); $new = tenant_number($t, 'receipt_ct', 'CT-'); $lines = []; $cash = 0;
    foreach (q('SELECT * FROM journal_lines WHERE tenant_id = ? AND journal_entry_id = ? ORDER BY line_no', [$t, $j['id']]) as $l) { $mine = $l['subledger_type'] === 'cash_account'; $cash += $mine || (int) $l['gl_account_id'] === $clearing ? 1 : 0; $lines[] = [(int) $l['branch_id'], $mine ? $clearing : (int) $l['gl_account_id'], bcsub($l['credit'], $l['debit'], 4), $l['customer_id'], $mine ? null : $l['subledger_type'], $mine ? null : $l['subledger_id'], $l['narration']]; }
    need($cash === 1, 'This entry was not received in cash, so it cannot be moved.'); return [$new, post_journal($t, ['branch' => (int) $j['branch_id'], 'date' => $day['business_date'], 'currency' => $j['currency'], 'source' => 'loan', 'reference' => $new, 'description' => 'Wrong entry ' . $row['reference'] . ' taken out'], $lines)];
}
/** Takes a payment off the instalments it paid. $last: later payments stand, so it comes off the last instalments that were paid, and the earlier ones stay paid. */
function unpay(int $t, array $l, array $split, bool $last): void
{
    $paid = $off = $rest = []; foreach ($l['items'] as $i) { foreach (LOAN_COLUMNS as $part => $c) { $paid[$part][(int) $i['id']] = $i["{$c}_paid"]; } }
    $take = static function (string $part, int $i, string $n) use (&$paid, &$off): string { $x = bccomp($paid[$part][$i] ?? '0', $n, 4) < 0 ? ($paid[$part][$i] ?? '0') : $n; if (bccomp($x, '0', 4) <= 0) { return $n; } $paid[$part][$i] = bcsub($paid[$part][$i], $x, 4); $off[$part][$i] = bcadd($off[$part][$i] ?? '0', $x, 4); return bcsub($n, $x, 4); };
    foreach ($split as $x) { $n = $last ? $x['amount'] : $take($x['component'], (int) $x['loan_schedule_item_id'], $x['amount']); $rest[$x['component']] = bcadd($rest[$x['component']] ?? '0', $n, 4); }
    foreach ($rest as $part => $n) { foreach (array_reverse(array_keys($paid[$part] ?? [])) as $i) { if (bccomp($n, '0', 4) > 0) { $n = $take($part, $i, $n); } } need(bccomp($n, '0', 4) === 0, 'The schedule has changed since this repayment, so it cannot be taken back.'); }
    foreach ($off as $part => $x) { $c = LOAN_COLUMNS[$part] . '_paid'; foreach ($x as $i => $n) { q("UPDATE loan_schedule_items SET $c = $c - ? WHERE tenant_id = ? AND id = ?", [$n, $t, $i]); } }
}
/** Makes the loan of an approved application, waiting to be paid out. Returns [loan ID, loan number]. */
function make_loan(int $t, array $day, array $a, array $p, string $n, int $term): array
{
    need($p['interest_rate'] !== null, 'This application has no interest rate. Return it, so that the rate is entered.'); $x = loan_terms($t, $p, $n, $day['business_date'], (int) $day['currency_decimals']); $number = check_digit_loan(tenant_number($t, 'loan', '3', 8)); q('INSERT INTO loans (tenant_id, branch_id, loan_number, loan_application_id, customer_id, loan_product_id, officer_user_id, currency, principal_amount, interest_method, interest_rate, rate_period, term_count, repayment_frequency, terms_snapshot) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', [$t, $a['branch_id'], $number, $a['id'], $a['customer_id'], $p['id'], $a['assigned_officer_id'], $day['currency'], $n, $p['interest_method'], $p['interest_rate'], $p['rate_period'], $term, $p['repayment_frequency'], json_encode($x, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE)]); $loan = (int) $GLOBALS['db']->lastInsertId(); q('UPDATE loan_applications SET interest_rate = ? WHERE tenant_id = ? AND id = ?', [$p['interest_rate'], $t, $a['id']]); // the application keeps the rate it was approved with
    audit('loan.approved', 'success', ['branch_id' => $a['branch_id'], 'target_type' => 'loan', 'target_id' => $loan, 'after' => ['number' => $number, 'amount' => $n, 'term' => $term, 'rate' => $p['interest_rate']]]); return [$loan, $number];
}
function check_digit_loan(string $digits): string { $sum = 0; foreach (str_split(strrev($digits)) as $i => $d) { $n = (int) $d * ($i % 2 === 0 ? 2 : 1); $sum += $n > 9 ? $n - 9 : $n; } return $digits . (10 - $sum % 10) % 10; }
/** Copies a posted loan record as its reversal and marks the original. */
function reverse_loan_row(int $t, string $table, array $row, string $ref, string $date, int $journal, string $reason, int $maker, ?int $approver): void
{
    $new = array_diff_key($row, array_flip(['id', 'created_at', 'updated_at', 'posted_at'])); $new = ['reference' => $ref, 'txn_date' => $date, 'status' => 'posted', 'journal_entry_id' => $journal, 'reversal_of_id' => $row['id'], 'reversal_reason' => $reason, 'created_by' => $maker, 'approved_by' => $approver, 'approved_at' => $approver === null ? null : gmdate('Y-m-d H:i:s'), 'posted_by' => $GLOBALS['kudixAccount']['id']] + $new; if (array_key_exists('notes', $new)) { $new['notes'] = 'Reversal of ' . $row['reference']; }
    q("INSERT INTO $table (" . implode(', ', array_keys($new)) . ') VALUES (' . implode(',', array_fill(0, count($new), '?')) . ')', array_values($new)); q("UPDATE $table SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $row['id']]);
}
/** Takes back the latest repayment of a loan. No approver: the officer corrects their own entry of the day from the call over report. $clearing: the ledger account that receives the money when it moves to the right account; later repayments then stay. */
function reverse_repayment(int $t, array $day, string $ref, string $reason, int $maker, ?int $approver, ?int $clearing = null): string
{
    $find = static fn(): ?array => one('SELECT * FROM loan_repayments WHERE tenant_id = ? AND reference = ?', [$t, $ref]); $r = $find(); need($r !== null, 'That repayment was not found.'); need($clearing !== null || $r['method'] !== 'transfer', 'This repayment came from a transfer. The General Manager can transfer it again.'); need($r['status'] === 'posted' && $r['reversal_of_id'] === null, 'This repayment has already been reversed.'); $id = (int) $r['loan_id']; if ($clearing !== null) { $gf = gf_account($t, (int) q('SELECT customer_id FROM loans WHERE tenant_id = ? AND id = ?', [$t, $id])->fetchColumn(), true); } [$new, $j] = $clearing === null ? undo_receipt($t, $day, $r, $reason, $maker, $approver) : clear_receipt($t, $day, $r, $reason, $clearing); $l = lock_loan($t, $id); need_other($t, $l); $r = $find(); $date = $day['business_date']; need($r['status'] === 'posted' && $r['reversal_of_id'] === null, 'This repayment has already been reversed.');
    $later = one("SELECT id FROM loan_repayments WHERE tenant_id = ? AND loan_id = ? AND id > ? AND status = 'posted' AND reversal_of_id IS NULL LIMIT 1", [$t, $id, $r['id']]) !== null; need(!$later || $clearing !== null, 'Reverse the later repayments of this loan first.'); need($clearing === null || $r['repayment_type'] !== 'early_settlement', 'This payment paid the whole loan off early, so it cannot be moved. Ask for a reversal on its receipt.'); $split = q('SELECT x.*, i.loan_schedule_id FROM loan_repayment_allocations x JOIN loan_schedule_items i ON i.tenant_id = x.tenant_id AND i.id = x.loan_schedule_item_id WHERE x.tenant_id = ? AND x.loan_repayment_id = ?', [$t, $r['id']])->fetchAll(); reverse_loan_row($t, 'loan_repayments', ($clearing === null ? [] : ['method' => 'transfer', 'teller_session_id' => null]) + $r, $new, $date, $j, $reason, $maker, $approver);
    if ($r['repayment_type'] !== 'recovery') {
        need(in_array($l['status'], [...LOAN_LIVE, 'closed'], true), 'This loan has been written off since.'); need((int) $split[0]['loan_schedule_id'] === (int) $l['schedule']['id'], 'The schedule has changed since this repayment, so it cannot be reversed.'); need($l['status'] !== 'closed' || one("SELECT id FROM loan_collateral WHERE tenant_id = ? AND loan_application_id = ? AND status = 'released' LIMIT 1", [$t, $l['loan_application_id']]) === null, 'The collateral has been released since the loan closed.');
        unpay($t, $l, $split, $later);
        if ($r['repayment_type'] === 'early_settlement') { q('UPDATE loan_schedules SET is_current = 0 WHERE tenant_id = ? AND id = ?', [$t, $l['schedule']['id']]); q('UPDATE loan_schedules SET is_current = 1 WHERE tenant_id = ? AND loan_id = ? AND version_no = ?', [$t, $id, (int) $l['schedule']['version_no'] - 1]); }
        $back = (string) q("SELECT COALESCE(SUM(credit - debit),0) FROM journal_lines WHERE tenant_id = ? AND journal_entry_id = ? AND subledger_type = 'loan_interest' AND subledger_id = ?", [$t, $r['journal_entry_id'], $id])->fetchColumn(); q("UPDATE loans SET accrued_interest = accrued_interest + ?, status = 'active', closed_on = NULL WHERE tenant_id = ? AND id = ?", [$back, $t, $id]); if ($l['status'] === 'closed') { q("UPDATE loan_guarantors SET status = 'verified', released_at = NULL WHERE tenant_id = ? AND loan_application_id = ? AND status = 'released'", [$t, $l['loan_application_id']]); } refresh_loan($t, $id, $date);
    }
    if ($r['method'] === 'gf' || $l['status'] === 'closed' || $r['repayment_type'] === 'recovery') { restore_gf($t, (int) $l['loan_application_id'], (int) $l['customer_id'], 'Loan ' . $l['loan_number'] . ' is to be paid again'); }
    tell_cancelled($t, $ref, $new, [[$l['customer_id'], money($r['amount'], $l['currency']), $l['loan_number']]]);
    audit('loan.repayment_reversed', 'success', ['branch_id' => $l['branch_id'], 'target_type' => 'loan', 'target_id' => $id, 'reason' => $reason, 'after' => ['receipt' => $ref, 'reversal' => $new, 'journal' => $j]]); return $new;
}
/** Takes back a payout before anything has been repaid. The loan waits to be paid out again. */
function reverse_disbursement(int $t, array $day, string $ref, string $reason, int $maker, int $approver): string
{
    $r = one('SELECT * FROM loan_disbursements WHERE tenant_id = ? AND reference = ?', [$t, $ref]); need($r !== null, 'That payout was not found.'); $id = (int) $r['loan_id']; [$new, $j] = undo_receipt($t, $day, $r, $reason, $maker, $approver); $l = lock_loan($t, $id); need_other($t, $l); $r = one('SELECT * FROM loan_disbursements WHERE tenant_id = ? AND id = ?', [$t, $r['id']]); $date = $day['business_date']; need($r['status'] === 'posted' && $r['reversal_of_id'] === null, 'This payout has already been reversed.');
    need(in_array($l['status'], LOAN_LIVE, true) && (int) $l['schedule']['version_no'] === (int) q("SELECT MAX(version_no) FROM loan_schedules WHERE tenant_id = ? AND loan_id = ? AND reason = 'original'", [$t, $id])->fetchColumn(), 'This loan has changed since the payout, so it cannot be reversed.'); need($l['refinanced_from_id'] === null, 'This loan paid off an older loan, so its payout cannot be reversed.'); need(one("SELECT id FROM loan_repayments WHERE tenant_id = ? AND loan_id = ? AND status = 'posted' AND reversal_of_id IS NULL LIMIT 1", [$t, $id]) === null, 'Reverse the repayments of this loan first.');
    need(one("SELECT id FROM loan_charges WHERE tenant_id = ? AND loan_id = ? AND loan_schedule_item_id IS NOT NULL AND status = 'posted' AND reversal_of_id IS NULL LIMIT 1", [$t, $id]) === null, 'Reverse the later charges on this loan first.'); reverse_loan_row($t, 'loan_disbursements', $r, $new, $date, $j, $reason, $maker, $approver);
    if (bccomp($l['accrued_interest'], '0', 4) !== 0) { post_journal($t, ['branch' => (int) $l['branch_id'], 'date' => $date, 'currency' => $l['currency'], 'source' => 'loan', 'reference' => null, 'description' => 'Interest taken back ' . loan_label($l)], loan_lines($t, $l, $date, [['interest', neg(bcadd($l['accrued_interest'], '0', 4)), null], ['interest_income', bcadd($l['accrued_interest'], '0', 4), null]])); }
    foreach (q("SELECT * FROM loan_charges WHERE tenant_id = ? AND loan_id = ? AND journal_entry_id = ? AND status = 'posted' ORDER BY id", [$t, $id, $r['journal_entry_id']])->fetchAll() as $n => $c) { reverse_loan_row($t, 'loan_charges', $c, $new . '-F' . ($n + 1), $date, $j, $reason, $maker, $approver); }
    q('UPDATE loan_schedules SET is_current = 0 WHERE tenant_id = ? AND loan_id = ?', [$t, $id]); q("UPDATE loans SET status = 'pending_disbursement', principal_outstanding = 0, interest_outstanding = 0, fees_outstanding = 0, penalty_outstanding = 0, accrued_interest = 0, days_overdue = 0, arrears_amount = 0, accrual_suspended = 0, disbursed_on = NULL, first_due_on = NULL, matures_on = NULL WHERE tenant_id = ? AND id = ?", [$t, $id]); q("UPDATE loan_applications SET status = 'approved' WHERE tenant_id = ? AND id = ?", [$t, $l['loan_application_id']]);
    tell_cancelled($t, $ref, $new, [[$l['customer_id'], money($r['amount'], $l['currency']), $l['loan_number']]]);
    audit('loan.disbursement_reversed', 'success', ['branch_id' => $l['branch_id'], 'target_type' => 'loan', 'target_id' => $id, 'reason' => $reason, 'after' => ['receipt' => $ref, 'reversal' => $new, 'journal' => $j]]); return $new;
}
/** Cancels an unpaid fee or penalty, or gives back an upfront fee before the loan is paid out. */
function reverse_charge(int $t, array $day, string $ref, string $reason, int $maker, int $approver): string
{
    $c = one('SELECT * FROM loan_charges WHERE tenant_id = ? AND reference = ?', [$t, $ref]); need($c !== null, 'That charge was not found.'); $upfront = $c['loan_schedule_item_id'] === null; [$new, $j] = undo_receipt($t, $day, $c, $reason, $maker, $approver); $l = lock_loan($t, (int) $c['loan_id']); need_other($t, $l); $c = one('SELECT * FROM loan_charges WHERE tenant_id = ? AND id = ?', [$t, $c['id']]); need($c['status'] === 'posted' && $c['reversal_of_id'] === null, 'This charge has already been reversed.');
    if ($upfront) { need($l['status'] === 'pending_disbursement', 'This fee can be given back only before the loan is paid out.'); }
    else { $part = $c['charge_type'] === 'penalty' ? 'penalty' : 'fee'; $i = array_column($l['items'], null, 'id')[$c['loan_schedule_item_id']] ?? null; need(in_array($l['status'], LOAN_LIVE, true) && $i !== null && bccomp(item_left($i, $part), $c['amount'], 4) >= 0, 'This charge has been paid, or the schedule has changed since, so it cannot be reversed.'); $k = LOAN_COLUMNS[$part] . '_due'; q("UPDATE loan_schedule_items SET $k = $k - ? WHERE tenant_id = ? AND id = ?", [$c['amount'], $t, $i['id']]); }
    reverse_loan_row($t, 'loan_charges', $c, $new, $day['business_date'], $j, $reason, $maker, $approver); refresh_loan($t, (int) $l['id'], $day['business_date']); audit('loan.charge_reversed', 'success', ['branch_id' => $l['branch_id'], 'target_type' => 'loan', 'target_id' => $l['id'], 'reason' => $reason, 'after' => ['charge' => $ref, 'reversal' => $new, 'amount' => $c['amount']]]); return $new;
}

/** Checks of an application against the product's own rules: [rule, met, detail]. */
function loan_checks(int $t, array $a, array $p, ?array $assessment, string $date): array
{
    $c = one('SELECT * FROM customers WHERE tenant_id = ? AND id = ?', [$t, $a['customer_id']]); $x = json_decode((string) $p['eligibility_rules'], true) ?: []; $r = [['KYC approved', $c['kyc_status'] === 'approved', ucfirst(str_replace('_', ' ', $c['kyc_status']))]]; $n = $a['approved_amount'] ?? $a['requested_amount'];
    if ($c['customer_type'] === 'individual' && (isset($x['min_age']) || isset($x['max_age']))) { $born = q('SELECT date_of_birth FROM customer_individuals WHERE tenant_id = ? AND customer_id = ?', [$t, $c['id']])->fetchColumn(); $age = $born ? (new DateTimeImmutable($born))->diff(new DateTimeImmutable($date))->y : null; $r[] = ['Age', $age !== null && $age >= ($x['min_age'] ?? 0) && $age <= ($x['max_age'] ?? 200), $age === null ? 'Date of birth is missing' : $age . ', allowed ' . ($x['min_age'] ?? 0) . ' to ' . ($x['max_age'] ?? 'any')]; }
    if (isset($x['min_customer_days'])) { $d = $c['joined_on'] === null ? 0 : max(0, days_between($c['joined_on'], $date)); $r[] = ['Time as a customer', $d >= $x['min_customer_days'], $d . ' days, needs ' . $x['min_customer_days']]; }
    $rate = $a['gf_percent'] ?? gf_rule($p); $needs = gf_needed($rate, $n, 2); $held = in_array($a['status'], ['draft', 'rejected', 'withdrawn', 'expired'], true) ? gf_free(gf_account($t, (int) $c['id'])) : (gf_hold($t, (int) $a['id'])['amount'] ?? '0'); if ($rate === null) { $r[] = ['Guaranteed fund', false, 'The General Manager has not set the guaranteed fund percentage of this product']; } elseif (bccomp($rate, '0', 6) > 0) { $r[] = ['Guaranteed fund', bccomp($held, $needs, 4) >= 0, money($held) . ($a['status'] === 'draft' ? ' free, needs ' : ' held, needs ') . money($needs) . ' (' . gf_share($rate) . ')']; }
    $live = one("SELECT COUNT(*) AS n, COALESCE(MAX(days_overdue),0) AS late FROM loans WHERE tenant_id = ? AND customer_id = ? AND status IN ('active','in_arrears')", [$t, $c['id']]); $others = count(loan_places($t, [(int) $c['id']], (int) $a['id'])[(int) $c['id']] ?? []); $most = min(LOANS_AT_ONCE - 1, $x['max_loans'] ?? LOANS_AT_ONCE); $r[] = ['Other loans of this customer', $others <= $most, $others . ', allowed ' . $most]; $r[] = ['No overdue loan', (int) $live['late'] === 0, $live['late'] . ' days overdue'];
    if (isset($x['max_dsr']) && ($a['group_loan_id'] ?? null) === null) { $r[] = ['Repayments as a share of income', $assessment !== null && $assessment['debt_service_ratio'] !== null && bccomp($assessment['debt_service_ratio'], (string) $x['max_dsr'], 6) <= 0, ($assessment === null || $assessment['debt_service_ratio'] === null ? 'Not assessed' : round((float) $assessment['debt_service_ratio'], 1) . '%') . ', allowed ' . (float) $x['max_dsr'] . '%']; }
    $g = one("SELECT COUNT(*) AS n, COALESCE(SUM(status = 'verified'),0) AS ok FROM loan_guarantors WHERE tenant_id = ? AND loan_application_id = ? AND status <> 'rejected'", [$t, $a['id']]); if ((int) $p['min_guarantors'] > 0) { $r[] = ['Verified guarantors', (int) $g['ok'] >= (int) $p['min_guarantors'], $g['ok'] . ' of ' . $p['min_guarantors']]; }
    if ($p['collateral_required']) { $v = (int) q("SELECT COUNT(DISTINCT s.id) FROM loan_collateral s JOIN loan_collateral_valuations v ON v.tenant_id = s.tenant_id AND v.collateral_id = s.id WHERE s.tenant_id = ? AND s.loan_application_id = ? AND s.status IN ('pending','held')", [$t, $a['id']])->fetchColumn(); $r[] = ['Valued collateral', $v > 0, $v . ' items']; }
    return $r;
}
/** Repayments in a year, for changing a term from one frequency to another. */
const LOAN_A_YEAR = ['daily' => 260, 'weekly' => 52, 'biweekly' => 26, 'monthly' => 12, 'quarterly' => 4];
/** The number of instalments in a number of months. */
function instalments_in(string $frequency, float $months): int { return max(1, (int) round($frequency === 'bullet' ? $months : $months * LOAN_A_YEAR[$frequency] / 12)); }
/** The whole months that a number of instalments lasts, or null when it is not a whole number. */
function whole_months(string $frequency, int $n): ?int { if ($frequency === 'bullet') { return $n; } $m = max(1, (int) round($n * 12 / LOAN_A_YEAR[$frequency])); return instalments_in($frequency, $m) === $n ? $m : null; }
/** The number of months that a number of instalments lasts, to one decimal when they are not whole. */
function loan_months(string $frequency, int $n): string { $m = whole_months($frequency, $n); return $m !== null ? (string) $m : (string) (round($n * 120 / LOAN_A_YEAR[$frequency]) / 10); }
/** How long a loan lasts, such as 6 months. Older daily loans counted Saturdays and Sundays too; their dates show it. */
function months_text(string $frequency, int $n, ?string $first = null, ?string $last = null): string { $all = $frequency === 'daily' && $n > 5 && $first !== null && $last !== null && days_between($first, $last) === $n - 1; $m = $all ? null : whole_months($frequency, $n); return $m === null ? ($all ? 'about ' . round($n * 12 / 365, 1) : loan_months($frequency, $n)) . ' months' : $m . ($m === 1 ? ' month' : ' months'); }
/** The product as this application uses it: with the rate entered on the application, when there is one, and the frequency chosen there with its shortest and longest term. */
function application_product(array $p, ?string $frequency, ?string $rate = null): array
{
    if ($rate !== null) { $p['interest_rate'] = $rate; } $own = $p['repayment_frequency']; if ($frequency === null || $frequency === $own || $own === 'bullet' || !isset(LOAN_A_YEAR[$frequency])) { return $p; } $by = LOAN_A_YEAR[$frequency] / LOAN_A_YEAR[$own];
    return ['repayment_frequency' => $frequency, 'min_term' => max(1, (int) round($p['min_term'] * $by)), 'max_term' => max(1, (int) round($p['max_term'] * $by))] + $p;
}
/** The interest rate entered on an application. Null when the product has its own rate: that one counts, and whatever was sent is ignored. */
function entered_rate(array $p, string $given): ?string
{
    if ($p['interest_rate'] !== null) { return null; } $x = trim(rtrim(trim($given), '%')); need($x !== '', 'Enter the interest rate, percent ' . LOAN_RATE_PERIODS[$p['rate_period']] . '. ' . $p['name'] . ' has no fixed rate.');
    need(preg_match('/^\d{1,3}(\.\d{1,6})?$/', $x) === 1 && bccomp($x, '100', 6) <= 0, 'Interest rate: enter a percentage, for example 3.5.'); return bcadd($x, '0', 6);
}
/** The rate in words, such as 3% a month. */
function rate_words(array $p): string { return $p['interest_rate'] === null ? 'Entered on each application' : (float) $p['interest_rate'] . '% ' . LOAN_RATE_PERIODS[$p['rate_period']]; }
/** What the browser needs to work out the interest while the form is filled in. */
function rate_rule(array $p): array { return ['rate' => $p['interest_rate'] === null ? null : (float) $p['interest_rate'], 'method' => $p['interest_method'], 'period' => $p['rate_period'], 'word' => LOAN_RATE_PERIODS[$p['rate_period']], 'days' => (int) $p['day_count'], 'skip' => $p['grace_type'] === 'principal' ? (int) $p['grace_instalments'] : 0, 'wait' => $p['first_repayment_days'] === null ? null : max(1, (int) $p['first_repayment_days']), 'months' => $p['usual_months'] === null ? null : (int) $p['usual_months']]; }
/** The frequencies an application may choose. A loan repaid once keeps its own. */
function application_frequencies(array $p): array { return $p['repayment_frequency'] === 'bullet' ? ['bullet' => LOAN_FREQUENCY['bullet']] : array_intersect_key(LOAN_FREQUENCY, ['daily' => 1, 'weekly' => 1, 'biweekly' => 1, 'monthly' => 1, $p['repayment_frequency'] => 1]); }
/** The date of the last instalment, before any move off weekends. */
function last_due(array $p, string $first, int $term): string { return $p['repayment_frequency'] === 'bullet' ? $first : plus_periods($p['repayment_frequency'], $first, max(0, paying_count($p, $term) - 1)); }
/** The number of instalments that ends on or before a date. */
function term_until(array $p, string $first, string $end): int { $n = 0; while ($n < 800 && plus_periods($p['repayment_frequency'], $first, $n) <= $end) { $n++; } return $n + ($p['grace_type'] === 'principal_and_interest' ? (int) $p['grace_instalments'] : 0); }
/** The instalment as a monthly amount, for comparing with monthly income. */
function monthly_instalment(array $product, string $principal, int $term, string $date, int $dec): string
{
    $x = loan_terms(0, ['id' => 0] + $product, $principal, $date, $dec); $x['fees'] = []; $items = loan_plan($x, $principal, $term, first_due($x, $date, $term), '0', $dec); $most = '0'; foreach ($items as $i) { $n = bcadd($i['principal'], $i['interest'], 4); if (bccomp($n, $most, 4) > 0) { $most = $n; } }
    return money_round(match ($product['repayment_frequency']) { 'daily' => bcdiv(bcmul($most, '260', 8), '12', 12), 'weekly' => bcdiv(bcmul($most, '52', 8), '12', 12), 'biweekly' => bcdiv(bcmul($most, '26', 8), '12', 12), 'quarterly' => bcdiv($most, '3', 12), 'bullet' => bcdiv($most, (string) $term, 12), default => $most }, $dec);
}
/** The stage that comes after an approval, or null when no more approval is needed. An optional stage is skipped when an earlier stage may approve the amount alone. */
function next_stage(int $t, int $product, int $after, string $amount): ?array
{
    $enough = false; foreach (q('SELECT s.*, r.name AS role_name FROM loan_product_stages s LEFT JOIN roles r ON r.tenant_id = s.tenant_id AND r.id = s.role_id WHERE s.tenant_id = ? AND s.loan_product_id = ? AND (r.id IS NULL OR r.is_active = 1) ORDER BY s.stage_no', [$t, $product]) as $s) { if ((int) $s['stage_no'] <= $after) { $enough = $enough || ($s['max_amount'] !== null && bccomp($amount, $s['max_amount'], 4) <= 0); continue; } if ($s['is_required'] || !$enough) { return $s; } } return null;
}
// KUDIX:BLOCK LOANS END

// KUDIX:BLOCK GUIDE START
// Every job in KUDIX. Find a task shows this list, and the assistant answers from it.

/** The place of a page as this institution sees it. The short menu of a loan and guaranteed fund institution has other places than the full one. */
function places(string $text): string
{
    static $short = null; $short ??= gf_only() ? ['Cash, then Tills and vaults' => 'Tills', 'Cash, then Deposit reconciliation' => 'All tasks, then Reconcile guaranteed fund deposits and loan repayments', 'Cash, then Call over report' => 'Call over', 'Cash, then ' => '', 'Open Balance check' => 'Open Reconcile', 'Balance check, ' => 'Reconcile, ', 'Deposits, ' => 'Deposit, ', 'Loans, then Applications' => 'Applications', 'Loans, then Officers and PAR' => 'PAR', 'Guaranteed fund, then' => 'More, then', 'Reports, then All reports' => 'More, then Reports', 'Administration, then Support' => 'More, then Support', 'Administration, then Messages' => 'Messages', 'Administration, then Subscription' => 'Subscription', 'Administration, then' => 'Settings, then', 'or Administration, then' => 'or Settings, then', 'Accounting, then Accounting overview' => 'Accounting overview', 'Accounting, then Periods' => 'Month/year close', 'Accounting, then' => 'Accounts, then'] : []; static $grouped = null; $grouped ??= $short !== [] && menu_grouped() ? ['Cash, then Tills and vaults' => 'Cash, then Tills', 'Cash, then Call over report' => 'Cash, then Call over', 'Cash, then Day close' => 'Closing, then Day close', 'Cash, then Closed days' => 'Closing, then Closed days', 'Cash, then ' => 'Cash, then ', 'Open Balance check' => 'Open Customers, then Reconcile', 'Balance check, then find' => 'Customers, then Reconcile: find', 'Balance check, find' => 'Customers, then Reconcile: find', 'Customers, find the person' => 'Customers, then All customers: find the person', 'Customers: open the customer' => 'Customers, then All customers: open the customer', 'Customers, then Import' => 'Customers, then All customers, then Import', 'Loans, then Applications' => 'Loans, then Loan applications', 'Loans, then Officers and PAR' => 'Loans, then Officers and PAR', 'More, then Pay off from guaranteed fund' => 'Loans, then Pay off from guaranteed fund', 'Guaranteed fund, then' => 'Customers, then', 'Accounting, then Periods' => 'Closing, then Month/year close'] + $short : $short; $short = $grouped; return $short === [] ? $text : strtr($text, $short);
}
/** Group => [what a person wants to do, page, how, permission or several that are all needed, plan module]. */
function task_list(): array
{
    $gf = gf_only(); $teams = $gf && menu_grouped() ? 'Customers, then Groups' : ($gf ? 'Groups' : 'Loans, then Groups'); $wide = can('loans.approve') || can('reports_cash.view'); $tasks = [
    'Customers' => [
        ['Add a new customer', 'customer_add.php', 'New, then Customer', 'customers.create'], ['Bring in many customers from Excel', 'customer_import.php', 'Customers, then Import from Excel', 'customers.create'], ['Check a customer\'s balance', 'balance.php', 'Balance check, then find the customer', ['customers.view', 'loans.view'], 'loans'], ['Reconcile a customer\'s balance with their card', 'balance.php', 'Balance check, find the customer, then choose the two dates', ['deposit_checks.create', 'loans.view'], 'loans'], ['Add or change the guarantor of a customer', 'customers.php', 'Open the customer, then Guarantors', 'customers.edit'], ['Correct or update a customer', 'customers.php', 'Customers, find the person, then Edit', 'customers.edit'],
        ['Add a photo or ID document', 'customers.php', 'Open the customer, then KYC', 'kyc.upload'], ['Approve a customer\'s KYC', 'customers.php?kyc=waiting', 'Open the customer, then KYC: add the document and press Approve KYC', 'kyc.review'],
    ],
    'Loans' => [
        ['Create a group', 'customer_add.php?type=group', $teams . ', then New group', 'customers.create'], ['Add or remove group members', 'groups.php', $teams . ': open the group, then Add a member', 'customers.edit'],
        ...($gf ? [['Apply for a group loan', 'group_apply.php', $teams . ': open the group, then Apply for a group loan', 'loan_applications.create', 'loans'], ['See what each group member owes', 'groups.php', $teams . ': type the name of the group', ['customers.view', 'loans.view'], 'loans'], ['Take the processing and application fee', 'take_deposit.php', 'Deposits, type the account number, then the fee box', 'loans.repay', 'loans']] : []),
        ['Start a new loan application', 'loan_apply.php', 'New, then Loan application', 'loan_applications.create', 'loans'], ['Check and send in an application', 'loan_applications.php', 'Loans, then Applications', 'loan_applications.assess', 'loans'], ['Approve or refuse a loan application', 'loan_applications.php?mine=1', 'Approvals, then Approve or reject beside the loan', 'loan_applications.approve', 'loans'], ['Pay out an approved loan', $wide ? 'disbursements.php' : 'loans.php?status=pending_disbursement', $wide ? 'Loans, then Disbursement: press Pay out' : 'Open the loan, then Pay out', 'loans.disburse', 'loans'], ...($wide ? [['See the record of loans paid out', 'disbursements.php', 'Loans, then Disbursement: under Disbursement record', 'loans.view', 'loans']] : []),
        $gf ? ['Take a loan repayment', 'take_deposit.php', 'Deposits, then type the account number', 'loans.repay', 'loans'] : ['Take a loan repayment', 'loan_repay.php', 'Loans, then Take repayment', 'loans.repay', 'loans'], ['Approve a loan repayment that needs approval', 'approvals.php', 'Approvals, open the request, then Approve', ['approvals.approve', 'loans.approve'], 'loans'], ['See the credit history of a customer', 'customers.php', 'Customers: open the customer, then Credit history', 'loans.view', 'loans'], ['Check PAR and see late customers', 'credit_officers.php', 'Loans, then Officers and PAR', 'loans.view', 'loans'], ['Record a call or visit to a late customer', 'loans.php?late=1', 'Open the loan, then Follow-up', 'loan_recovery.create', 'loans'], ['Print a loan agreement or schedule', 'loans.php', 'Open the loan, then Agreement', 'loans.view', 'loans'],
    ],
    'Savings and cash' => [
        ['Open a savings account', 'savings_open.php', 'New, then Savings account', 'savings_accounts.create', 'savings'], $gf ? ['Open the tills of the officers', 'cash.php', 'Cash, then Tills and vaults: choose Open till, or Open all tills', 'teller_sessions.approve', 'savings'] : ['Open my till', 'till.php', 'Cash, then My till', 'teller_sessions.open', 'savings'], ...($gf ? [['Count and close a till', 'day_close.php', 'Cash, then Day close', ['teller_sessions.approve', 'periods.view'], 'savings'], ['Pay back guaranteed fund to a customer', 'counter.php', 'Customers, then Guaranteed fund withdrawal. Only the General Manager does this', 'savings_transactions.withdraw', 'savings']] : [['Close my till', 'till.php', 'Cash, then My till: count by note and coin, then close', 'teller_sessions.close', 'savings']]), $gf ? ['Take a guaranteed fund deposit', 'take_deposit.php', 'Deposits, then type the account number', 'savings_transactions.deposit', 'savings'] : ['Take a deposit or pay a withdrawal', 'counter.php', 'Counter', 'savings_transactions.deposit', 'savings'], ['See what each officer entered (call over report)', 'call_over.php', 'Cash, then Call over report', 'deposit_checks.view'], ['Reverse my wrong entry of today', 'call_over.php', 'Cash, then Call over report: choose your name, then Reverse', ['savings_transactions.reverse', 'teller_sessions.open']], ['Reverse a wrong entry of an officer', 'call_over.php', 'Cash, then Call over report: choose the officer, then Reverse', ['savings_transactions.reverse', 'teller_sessions.approve']], ['Reconcile guaranteed fund deposits and loan repayments', 'deposit_reconcile.php', 'Cash, then Deposit reconciliation', 'deposit_checks.view'], ['Pay off a loan from the guaranteed fund', 'loan_repay.php', $gf ? 'More, then Pay off from guaranteed fund' : 'Find the loan, then choose From the guaranteed fund', $gf && can('loans.approve') ? 'loans.approve' : 'loans.repay', 'loans'], ['Approve a deposit, withdrawal or transfer that is pending', 'approvals.php', 'Approvals, open the request, then Approve', ['approvals.approve', 'savings_transactions.approve'], 'savings'],
        ['Finish a deposit or withdrawal after approval', $gf ? 'take_deposit.php' : 'counter.php', ($gf ? 'Deposits' : 'Counter') . ', under Your requests', 'savings_transactions.deposit', 'savings'], ['Cancel a wrong deposit or withdrawal', 'savings_transactions.php', ($gf ? 'Guaranteed fund, then Guaranteed fund transactions' : 'Savings, then Transactions') . ': open the receipt and ask for a reversal', 'savings_transactions.reverse', 'savings'], [$gf ? 'Print a guaranteed fund statement' : 'Print a savings statement', 'savings_accounts.php', 'Open the account, then Statement', 'savings_accounts.view', 'savings'], ['Receive the cash of an officer and confirm it', 'call_over.php', 'Cash, then Call over report: count the cash, then Confirm cash', ['deposit_checks.view', 'cash.transfer'], 'savings'], ['Move cash between bank, vault and till', 'cash_transfer.php?new=1', 'Accounting, then Vault: press Move cash', 'cash.transfer', 'savings'], ['Approve, send or receive a cash transfer', 'vault.php', 'Accounting, then Vault: the first list shows what waits for you', ['cash.transfer', 'cash.approve'], 'savings'], ['Count a vault or a till', 'cash_count.php', 'Accounting, then Vault: press Count the vault', ['cash.transfer', 'cash.approve'], 'savings'], ['Settle a cash shortage or overage', 'cash_case.php', 'Accounting, then Vault: press Cash differences', ['cash.transfer', 'cash.approve'], 'savings'], ['Ask the vault for cash, or return cash', 'till.php', 'My till: open Move cash in or out of the till', 'teller_sessions.open', 'savings'], ['Move a wrong entry to the right account after the day is closed', 'transfer.php', 'Cash, then Transfer a wrong entry: find the receipt, then the right account', 'fund_transfers.create'], ['Close the business day', 'day_close.php', 'Cash, then Day close', 'periods.close'], ['See the records of all closed days', 'closed_days.php', 'Cash, then Closed days', 'periods.view'], ['Open a fixed deposit', 'deposit_open.php', 'New, then Fixed deposit', 'fixed_deposits.create', 'fixed_deposits'], ['Ask a customer to pay with mobile money', 'payment_new.php', 'New, then Payment', 'payments.create', 'payments'],
    ],
    'Susu' => [
        ['Open a susu account', 'susu_open.php', 'New, then Susu account', 'susu_accounts.create', 'susu'], ['Record susu collections', 'collect.php', 'Susu, then Collect', 'susu_collections.create', 'susu'], ['Receive cash from a collector', 'remittances.php', 'Susu, then Collector cash', 'remittances.view', 'susu'], ['Pay out susu', 'susu_payout.php', 'Susu, then Pay out', 'susu_payouts.create', 'susu'], ['See what collectors are doing today', 'field_monitor.php', 'Susu, then Field monitor', 'susu_collections.view', 'susu'],
    ],
    'Accounting' => [
        ['See profit, assets and what is left to do', 'accounting.php', 'Accounting, then Accounting overview', 'reports_financial.view', 'accounting'], ['Record an accounting entry', 'journal_new.php', 'New, then Accounting entry', 'journals.create', 'accounting'], ['Approve an accounting entry', 'approvals.php', 'Approvals, open the request, then Approve', 'journals.approve', 'accounting'], ['See the balance sheet or income statement', 'financial_statements.php', 'Accounting, then Financial statements', 'reports_financial.view', 'accounting'],
        ['Record an expense', 'expense.php?new=1', 'New, then Expense', 'expenses.create', 'expenses'], ['Pay staff salaries', 'salaries.php', 'Accounts, then Salaries', 'salaries.view', 'expenses'], ['Match a bank statement', 'bank_accounts.php', 'Accounts, then Bank reconciliation', 'reconciliations.create', 'accounting'], ['Close a month or year', 'periods.php', 'Accounting, then Periods', 'periods.close', 'accounting'],
    ],
    'Running the institution' => [
        ['Print or download a report', 'reports.php', 'Reports, then All reports', 'reports_loans.view'], ['Add an area with its officer', 'areas.php', 'Administration, then Areas: Add an area, and choose New officer', ['areas.edit', 'staff.create']], ['Create an officer account', 'staff_member.php?role=cashier', 'New, then Staff member: choose the role Officer', 'staff.create'], ['Add an area and choose its officer', 'areas.php', 'Administration, then Areas', 'areas.edit'], ['Add a staff member', 'staff_member.php', 'New, then Staff member', 'staff.create'], ['Give someone another role', 'staff.php', 'Administration, then Staff', 'roles.assign'], ['Unlock a staff member or reset their password', 'staff.php', 'Administration, then Staff: open the person', 'staff.edit'], ['Add a branch', 'branches.php', 'Administration, then Branches', 'branches.create'], ['Change what a role may do', 'roles.php', 'Administration, then Roles', 'roles.edit'], ['Change the warning for very large amounts', 'rules.php', 'Administration, then Rules: Large amounts', 'settings.edit'], ['Change limits and approval rules', 'settings.php', 'Settings: KUDIX approves the change', 'settings.edit'], ['Choose the colour of the whole system', 'settings.php', 'Settings: Logo and colour, it changes at once', 'settings.edit'], ['Change the name, logo or details of the institution', 'settings.php', 'Settings: send the change, KUDIX approves it', 'settings.edit'], ['Choose which SMS go out', 'sms_settings.php', 'Settings, then SMS', 'integrations.view'], ['See your plan and invoices', 'subscription.php', 'Administration, then Subscription', 'settings.view'], ['See who changed what', 'audit_logs.php', 'Administration, then Audit log', 'audit.view'], ['Ask KUDIX for help', 'support.php', 'Administration, then Support', 'support.view'],
    ],
    ];
    foreach ($tasks as &$list) { foreach ($list as &$x) { $x[2] = places($x[2]); } unset($x); } unset($list);
    return $tasks;
}
// KUDIX:BLOCK GUIDE END

// KUDIX:BLOCK CHAT START
// The assistant: finds the answer that fits a question best, and sends it as JSON.
// It works on this server with the rules below: questions about KUDIX, figures, sums and dates never leave it. Only when nothing here fits, and only when the platform team has switched
// general questions on, is a question passed to the AI model (see the block AI). It only reads and explains; it never records or changes anything.
//
// A topic is ['ask' => question shown as a suggestion, 'words' => other words people use, 'kind' => count|how|why|who, 'answer' => text, answer array or function].
// 'does' names further words that ask for the same work, and 'plus' a small preference when two topics fit alike.  'like' is a pattern of whole questions that mean this topic.
// 'say' is what the AI is told when the answer itself is worked out for the person.
// 'when' marks a figure that can be given for any period: its function gets the first day, the last day and the period in words.
// An answer array holds 'text', 'rows' ([label, value]), 'list' (lines), 'links' ([label, page]), 'more' (further questions, or [label, question]),
// 'cards' (people or records with buttons), 'form' (a small calculator), 'want' (the assistant asked something back; the next message is the answer),
// 'hint' (what to type now) and 'tour' (the first link can be followed with step-by-step guidance on that page).
// The browser sends back which topic was last and what was asked. Both only choose among topics and tasks that this person has anyway.

/** Phrases that mean one thing, before the text is cut into words. */
const CHAT_PHRASES = ['~\bwho (has |have )?(changed|deleted|did|edited|created|entered|recorded|made)\b~u' => ' audit who ', '~\b(cant|cannot|can not|dont|do not|not able to|unable to)( i| we)? (see|find|access|open|view)\b~u' => ' hiddenpage ', '~\bmobile money\b|\bmomo\b|\bpaystack\b~u' => ' mobilemoney ', '~\bfixed deposits?\b|\bterm deposits?\b~u' => ' fixeddeposit ', '~\b(sign|log)(ed|ged|ging|ing)? ?(in|on)\b|\blogin\b~u' => ' signin ', '~\b(sign|log)(ed|ged|ging|ing)? ?(out|off)\b|\blogout\b~u' => ' signout ', '~\bpa(y|id|ying)[ -]?outs?\b|\bdisburs\w*~u' => ' payout ', '~\bset(ting)?[ -]?up\b|\bconfigur\w*~u' => ' setup ', '~\bpay(ing)?[ -]?back\b|\brepay\w*|\binstal?lments?\b~u' => ' repayment ', '~\b(credit|loan) officers?\b~u' => ' officer ', '~\bsender ?id\b|\bapi ?keys?\b~u' => ' sms ', '~\btext messages?\b|\btexts?\b~u' => ' sms ', '~\b(two|2)[ -]?(factor|fa|step)( authentication)?\b|\bauthenticator\b~u' => ' twofactor ', '~\bcash ?out\b|\btake(n)? (money )?out\b|\bwithdraw\w*~u' => ' withdrawal ', '~\bpay(ing)? in\b|\bput(ting)? (money )?in\b|\bpaid in\b|\bdeposit(s|ed|ing)?\b~u' => ' deposit ', '~\bexcel\b|\bcsv\b|\bspread ?sheets?\b~u' => ' excel ', '~\bportfolio at risk\b~u' => ' par ', '~\bbusiness (day|date)\b~u' => ' businessday ', '~\baudit (log|trail)\b~u' => ' audit ', '~\bonline (access|banking)\b~u' => ' online ', '~\bstarting codes?\b~u' => ' startcode ', '~\bread[ -]?only\b~u' => ' readonly ', '~\bwrite[ -]?off\b|\bwritten[ -]?off\b~u' => ' writeoff ', '~\bbank of ghana\b|\bbog\b|\borass\b~u' => ' regulator '];
/** Words that are treated as the first word of their group. */
const CHAT_SAME = ['customer client member people person depositor borrower', 'loan borrow lend lending credit', 'late overdue arrear default defaulter defaulted owing behind', 'approve approval authorise authorize authorisation confirm accept sanction decide', 'refuse reject decline', 'reversal reverse cancel undo wrong mistake error correct correction', 'delete remove erase', 'staff worker employee user colleague', 'add create new register enrol enroll upload attach', 'open start begin', 'change edit update modify amend', 'till drawer', 'collect collection collector', 'balance worth', 'report statistic', 'password passcode', 'unlock locked lock blocked block', 'support helpdesk', 'print printing pdf', 'photo picture image', 'plan subscription package module', 'waiting pending wait unapproved', 'notice notification alert bell', 'institution tenant company', 'invoice bill billing', 'expense spending', 'journal entry ledger', 'savings saving', 'rights permission allowed role', 'find search look lookup', 'close end closing', 'branch office'];
const CHAT_SKIP = ' a an the i me my we our us you your to of for in on at is are was were be been do does did can could should would will shall may might how what where when who whom which why please want need tell show give see get got has have had it its this that these those and or with from by as if so then there any some into about just also am im ive don dont doesnt cant now up out he she they them their his her thing go make let kindly like us one much many money system kudix ';

/** The words of a text that carry its meaning, in one common form. */
function chat_words(string $text): array
{
    static $same = null; if ($same === null) { $same = []; foreach (CHAT_SAME as $g) { $g = explode(' ', $g); foreach ($g as $w) { $same[$w] = $g[0]; } } }
    $text = preg_replace("~['’]~u", '', mb_strtolower($text)); $text = (string) preg_replace(array_keys(CHAT_PHRASES), array_values(CHAT_PHRASES), $text); $out = [];
    foreach (preg_split('~[^\p{L}\p{N}]+~u', $text, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $w) {
        if (mb_strlen($w) < 2 || str_contains(CHAT_SKIP, " $w ")) { continue; }
        foreach ([$w, preg_replace('~ies$~', 'y', $w), preg_replace('~s$~', '', $w), preg_replace('~(ing|ed|es)$~', '', $w), preg_replace('~(ing|ed|es)$~', 'e', $w)] as $form) { if (isset($same[$form])) { $w = $same[$form]; $out[$w] = true; continue 2; } }
        $out[mb_strlen($w) > 3 ? preg_replace(['~ies$~', '~([^s])s$~', '~(ing|ed)$~'], ['y', '$1', ''], $w) : $w] = true;
    }
    return array_map('strval', array_keys($out));
}
/** Whether two words are the same, allowing one wrong letter in a longer word. */
function chat_same(string $a, string $b): bool { return $a === $b || (strlen($a) > 4 && strlen($b) > 4 && $a[0] === $b[0] && !ctype_digit($a) && levenshtein(substr($a, 0, 60), substr($b, 0, 60)) === 1); }
/** Topics in order of how well they fit, as [score, topic, share of the question that the topic covers]. */
function chat_rank(string $question, array $topics): array
{
    $ask = chat_words($question); if ($ask === []) { return []; } $q = mb_strtolower($question); $sets = []; $seen = [];
    $kind = match (true) { preg_match('~\bwho (can|may|should|do|does|must|has|approves?)\b~u', $q) === 1 => 'who', preg_match('~\bwho (is|are|owes?)\b|\bwhich\b|\b(customers|people) who\b~u', $q) === 1 => 'count', preg_match('~\bwhy\b|\bmean(s|ing)?\b|\bexplain\b|\bwhat (is|are|does) (a |an |the )?(guaranteed |cash |balance |income |trial )?\w+\??$~u', $q) === 1 => 'why', preg_match('~\bhow (many|much)\b|\btoday\b|\btotals?\b|\blist\b|\bmy\b.*\b(balance|till)\b|\bany\b|\bare there\b|\bis (my|the)\b~u', $q) === 1 => 'count', preg_match('~\bhow\b|\bwhere\b|\bcan i\b|\bsteps?\b|\bwant to\b|\bneed to\b~u', $q) === 1 => 'how', default => '' };
    foreach ($topics as $n => $t) { $sets[$n] = [chat_words($t['ask']), chat_words(($t['words'] ?? '') . ' ' . implode(' ', $t['does'] ?? []))]; foreach (array_unique([...$sets[$n][0], ...$sets[$n][1]]) as $w) { $seen[$w] = ($seen[$w] ?? 0) + 1; } }
    $weight = static fn(string $w): float => log(1 + count($topics) / ($seen[$w] ?? 1)); $all = array_sum(array_map($weight, $ask)); $rank = [];
    foreach ($topics as $n => $t) {
        $hit = 0.0; $own = 0.0; foreach ($ask as $w) { foreach ([...$sets[$n][0], ...$sets[$n][1]] as $k => $x) { if (chat_same($w, $x)) { $hit += $weight($w) * ($w === $x ? 1 : .8); if ($k < count($sets[$n][0])) { $own += $weight($x); } break; } } }
        if ($hit <= 0) { continue; } $size = array_sum(array_map($weight, $sets[$n][0])); $score = .7 * $hit / $all + .3 * ($size > 0 ? min(1, $own / $size) : 0);
        // The kind of question decides between topics about the same thing, and so does the first word of a title, which is what someone wants to do.
        $is = $t['kind'] ?? 'how'; $fit = $kind === '' ? ($is === 'how' ? .04 : 0) : ($kind === $is || ($kind === 'who' && $is === 'how') ? .12 : ([$kind, $is] === ['how', 'count'] || [$kind, $is] === ['count', 'how'] ? -.15 : 0));
        $rank[] = [$score + $fit + ($is === 'how' && $kind !== 'count' && array_intersect([str_starts_with($t['ask'], 'How do I') ? $sets[$n][0][0] ?? '' : '', ...($t['does'] ?? [])], $ask) !== [] ? .14 : 0) + ($t['plus'] ?? 0) + (isset($t['like']) && preg_match($t['like'], $q) === 1 ? .5 : 0), $t, $hit / $all];
    }
    usort($rank, static fn($a, $b) => $b[0] <=> $a[0]); return $rank;
}
/** Ways to name a period, and what they mean on a business date. */
const CHAT_PERIODS = '~\b(?:(?:in|for|during|on|since) )?(today|yesterday|(?:this|last|past|previous) (?:week|month|year)|(?:the )?(?:last|past) \d{1,3} (?:days?|weeks?|months?)|(?:january|february|march|april|may(?= \d{4})|june|july|august|september|october|november|december)(?: \d{4})?)\b~u';
/** The period named in a question as [first day, last day, words], or null. */
function chat_period(string $text, string $today): ?array
{
    if (preg_match(CHAT_PERIODS, mb_strtolower($text), $m) !== 1) { return null; } $d = new DateTimeImmutable($today); $x = preg_replace(['~^the ~', '~\b(past|previous)\b~'], ['', 'last'], $m[1]); $f = static fn(DateTimeImmutable $a, DateTimeImmutable $b, string $w): array => [$a->format('Y-m-d'), $b->format('Y-m-d'), $w];
    if (preg_match('~^last (\d+) (day|week|month)~', $x, $n)) { $n[1] = max(1, (int) $n[1]); return $f($n[2] === 'month' ? $d->modify("-$n[1] months")->modify('+1 day') : $d->modify('-' . ($n[1] * ($n[2] === 'week' ? 7 : 1) - 1) . ' days'), $d, $x); }
    return match ($x) {
        'today' => $f($d, $d, 'today'), 'yesterday' => $f($d->modify('-1 day'), $d->modify('-1 day'), 'yesterday'),
        'this week' => $f($d->modify('monday this week'), $d, $x), 'last week' => $f($d->modify('monday last week'), $d->modify('sunday last week'), $x),
        'this month' => $f($d->modify('first day of this month'), $d, $x), 'last month' => $f($d->modify('first day of last month'), $d->modify('last day of last month'), $x),
        'this year' => $f($d->modify('first day of january'), $d, $x), 'last year' => $f($d->modify('first day of january last year'), $d->modify('last day of december last year'), $x),
        default => (static function () use ($x, $d, $f): array { [$month, $year] = [strtok($x, ' '), strtok(' ')]; $a = new DateTimeImmutable('first day of ' . $month . ' ' . ($year === false ? $d->format('Y') : $year)); if ($year === false && $a > $d) { $a = $a->modify('-1 year'); } $b = $a->modify('last day of this month'); return $f($a, $b > $d && $a <= $d ? $d : $b, 'in ' . ucfirst($month) . ' ' . $a->format('Y')); })(),
    };
}
/** Buttons for the other periods of a figure. */
function chat_periods(string $now): array { $r = []; foreach (['today', 'yesterday', 'this week', 'this month', 'last month'] as $p) { if ($p !== $now) { $r[] = [ucfirst($p), $p]; } } return array_slice($r, 0, 4); }
/** "today, 27/12/2026", or "last month, 01/11/2026 to 30/11/2026". */
function chat_dates(array $when): string { return (preg_match('~^last \d~', $when[2]) ? 'in the ' : '') . $when[2] . ', ' . show_date($when[0]) . ($when[0] === $when[1] ? '' : ' to ' . show_date($when[1])); }
/** Works out a sum such as "15% of 2,400" or "(120 + 80) x 3", or returns null when the text is not one. */
function chat_sum(string $text): ?string
{
    $s = (string) preg_replace(['~^(please )?(what(s| is|\'s)?|how much is|calculate|compute|work out|solve)\s+~u', '~[\s=?.]+$~u', '~\b(ghs|cedis)\b|gh¢|gh₵|₵~u', '~(?<=\d),(?=\d{3})~', '~\bmultiplied by\b|\btimes\b|×|(?<=[\d)%])\s*x\s*(?=[\d(])~u', '~\bdivided by\b|÷~u', '~\bplus\b~u', '~\bminus\b|−|–~u', '~\s*\bper ?cent\b~u'], ['', '', '', '', '*', '/', '+', '-', '%'], mb_strtolower(trim($text)));
    // Dates, phone numbers and account numbers are not sums.
    if (mb_strlen($s) > 120 || preg_match('~^[\d.+\-*/()% of]+$~', $s) !== 1 || preg_match('~\d\)?\s*%?\s*([+\-*/]|of)\s*\(?-?\d|%\s*of~', $s) !== 1 || preg_match('~(?<![\d.])0\d|\d{1,4}([/-])\d{1,2}\1\d{1,4}|\d{16}|\bf|o(?!f)|[^%\s]\s*of~', $s)) { return null; }
    preg_match_all('~\d+(?:\.\d+)?|of|[+\-*/()%]~', $s, $m); if (implode('', $m[0]) !== str_replace(' ', '', $s)) { return null; } $w = $m[0]; $n = 0; $end = static fn() => throw new RangeException();
    // Each part gives its value and whether it was written as a percentage: 200 + 10% is 220.
    $sum = null; $one = static function () use (&$one, &$sum, &$n, $w, $end): array { $x = $w[$n++] ?? $end(); if ($x === '-') { $r = $one(); return [bcsub('0', $r[0], 14), $r[1]]; } if ($x === '(') { $r = [$sum()[0], false]; if (($w[$n++] ?? '') !== ')') { $end(); } } else { $r = [is_numeric($x) ? $x : $end(), false]; } if (($w[$n] ?? '') === '%') { $n++; $r = [bcdiv($r[0], '100', 14), true]; } return $r; };
    $times = static function () use ($one, &$n, $w): array { $r = $one(); while (in_array($w[$n] ?? '', ['*', '/', 'of'], true)) { $by = $w[$n++]; $x = $one(); $r = [$by === '/' ? bcdiv($r[0], $x[0], 14) : bcmul($r[0], $x[0], 14), false]; } return $r; };
    $sum = static function () use ($times, &$n, $w): array { $r = $times(); while (in_array($w[$n] ?? '', ['+', '-'], true)) { $by = $w[$n++]; $x = $times(); if ($x[1] && !$r[1]) { $x[0] = bcmul($r[0], $x[0], 14); } $r = [$by === '+' ? bcadd($r[0], $x[0], 14) : bcsub($r[0], $x[0], 14), $r[1] && $x[1]]; } return $r; };
    try { [$r] = $sum(); if ($n !== count($w)) { return null; } } catch (RangeException) { return null; } catch (DivisionByZeroError) { return 'Nothing can be divided by 0.'; }
    $minus = $r[0] === '-'; $exact = bcadd($r, $minus ? '-0.0000005' : '0.0000005', 6); $show = static function (string $x): string { $minus = $x[0] === '-'; [$a, $b] = [...explode('.', ltrim($x, '-')), '']; $b = rtrim($b, '0'); $a = strrev(implode(',', str_split(strrev($a), 3))); return ($minus && trim("$a$b", '0,') !== '' ? '-' : '') . $a . ($b === '' ? '' : ".$b"); };
    return preg_replace(['~\s*([+*/]|(?<=[\d)%]) ?-|\bof\b)\s*~', '~\*~', '~/~', '~ {2,}~'], [' $1 ', '×', '÷', ' '], trim((string) preg_replace_callback('~\d+(\.\d+)?~', static fn($m) => $show($m[0]), $s))) . ' = ' . $show($exact) . '.';
}
/** Answers what day or time it is, which day a date falls on, and how far away it is. */
function chat_clock(string $text, string $today): ?string
{
    $now = new DateTimeImmutable('now', new DateTimeZone($GLOBALS['kudixTimezone'] ?? 'Africa/Accra')); $q = rtrim(mb_strtolower(trim($text)), '?. '); $say = static fn(DateTimeImmutable $d): string => $d->format('l, j F Y');
    if (preg_match('~^(what(s| is|\'s)? )?(the )?(current )?time( is it)?( now)?$~', $q)) { return 'It is ' . $now->format('H:i') . ' on ' . $say($now) . '.'; }
    if (preg_match('~^(what(s| is|\'s)? )?(today(\'?s)? (date|day)|(the )?(date|day) (is it )?(today|now)|(the )?(current )?date|day is (it|today)|date is (it|today))( today)?$~', $q)) { return 'Today is ' . $say($now) . '.' . ($today !== $now->format('Y-m-d') ? ' The business date is ' . show_date($today) . '.' : ''); }
    if (preg_match('~^(?:what|which) day (?:of the week )?(?:is|was|will|does|did)(?: be)? (.+?)(?: be| fall(?: on)?)?$~', $q, $m)) { $far = ''; } elseif (preg_match('~^how (?:many days|long)(?: is it| are there| are left| is left)? (until|till|to|before|since)(?: the)? (.+)$~', $q, $m)) { $far = $m[1]; $m[1] = $m[2]; } else { return null; }
    $x = (string) preg_replace(['~(\d)(st|nd|rd|th)\b~', '~,~', '~^(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})$~'], ['$1', ' ', '$3-$2-$1'], trim($m[1])); $x = ['christmas' => '25 december', 'christmas day' => '25 december', 'new year' => '1 january', 'new years day' => '1 january', 'independence day' => '6 march'][str_replace("'", '', $x)] ?? $x;
    $month = '(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)'; if (!preg_match("~^(?:\\d{4}-\\d{1,2}-\\d{1,2}|\\d{1,2} (?:of )?$month(?: +\\d{4})?|$month \\d{1,2}(?: +\\d{4})?)$~", $x)) { return null; } $x = str_replace(' of ', ' ', $x); $p = date_parse($x); if ($p['warning_count'] + $p['error_count'] > 0) { return null; }
    $d = $now->setTime(0, 0)->setDate($p['year'] ?: (int) $now->format('Y'), $p['month'], $p['day']); $n = (int) $now->setTime(0, 0)->diff($d)->format('%r%a'); if (!$p['year'] && ($far === 'since' ? $n > 0 : $n < 0)) { $d = $d->modify($far === 'since' ? '-1 year' : '+1 year'); $n = (int) $now->setTime(0, 0)->diff($d)->format('%r%a'); }
    $far = $n === 0 ? 'today' : ($n > 0 ? 'in ' . number_format($n) . ($n === 1 ? ' day' : ' days') : number_format(-$n) . ($n === -1 ? ' day ago' : ' days ago')); return $say($d) . ' is ' . $far . '.';
}
function chat_send(array $answer): never
{
    while (ob_get_level() > 0) { ob_end_clean(); } header('Content-Type: application/json; charset=UTF-8'); header('Cache-Control: no-store');
    echo json_encode($answer, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE); exit;
}
/** The answer of a topic, with what the window needs to go on from there. */
function chat_answer(array $topic, string $text, string $today): array
{
    $a = $topic['answer']; if (!empty($topic['when'])) { $when = chat_period($text, $today) ?? chat_period('today', $today); $a = $a($when); $a['more'] ??= chat_periods($when[2]); } elseif (is_callable($a)) { $a = $a($text); }
    return (is_string($a) ? ['text' => $a] : $a) + ['last' => $topic['ask'], 'known' => true];
}
/**
 * Answers one request of the chat window. $x holds:
 *   hello, start: greeting and first suggestions; todo: function that returns what waits for this person as [text, page] pairs;
 *   first: function that looks at a message before the topics do; else: the same, when no topic fits; help: the answer when nothing does;
 *   tasks: name => function that gets what the person typed after the assistant asked for a name or number; forms: name => function that gets the fields of a small form;
 *   ai: function that answers any other question, or null when that is switched off; ideas: suggestions that go to it; today: the business date.
 * A function under 'first' marks an answer that found nothing with 'lost' => true, so that a longer question goes on to the AI.
 */
function chat_run(array $topics, array $x): never
{
    $x += ['start' => [], 'todo' => static fn(): array => [], 'first' => static fn(string $t): ?array => null, 'else' => static fn(string $t): ?array => null, 'tasks' => [], 'forms' => [], 'ai' => null, 'ideas' => []]; $start = $x['start']; $ai = $x['ai']; if ($ai !== null) { $start = [...array_slice($start, 0, 4), ...array_slice($x['ideas'], 0, 1)]; $x['hello'] .= ' You can also ask me about anything else.'; } $today = $x['today'];
    // An open page asks now and then how much is waiting. This does not count as activity of the person.
    if ($_SERVER['REQUEST_METHOD'] === 'GET' && live_request()) { chat_send(['todo' => $x['todo']()]); }
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') { redirect('dashboard.php'); }
    csrf_check(); $text = trim((string) preg_replace('/\s+/u', ' ', input('q', 500))); $plain = trim(mb_strtolower((string) preg_replace('/[^\p{L}\p{N} ]+/u', ' ', $text))); $do = input('do', 10); $want = input('want', 30); $named = array_column($topics, null, 'ask'); $last = $named[input('last', 200)] ?? null; $offer = array_slice($start, 0, 3);
    // A question typed exactly as it is listed counts as chosen from the list, whatever its capitals.
    foreach ($named as $q => $_) { if (mb_strtolower(rtrim((string) $q, '?')) === rtrim(mb_strtolower($text), '?. ')) { $text = (string) $q; break; } }
    // Asks the AI. When it cannot answer, the nearest questions about KUDIX are offered.
    $wide = static function (string $text, array $near = []) use ($ai, $offer): never { $a = $ai($text); if (empty($a['ai']) && empty($a['retry'])) { $a['more'] = $near === [] ? $offer : $near; } chat_send($a); };
    if ($do === 'hello') { unset($_SESSION['ai_talk'], $_SESSION['ai_names']); chat_send(['text' => $x['hello'], 'todo' => $x['todo'](), 'more' => $start, 'all' => array_keys($named)]); }
    if ($do === 'form') { $form = $x['forms'][input('form', 30)] ?? null; if ($form === null) { chat_send(['text' => 'That is no longer available. Ask me again.', 'more' => $offer]); } chat_send($form()); }
    if ($do === 'other' && $ai !== null && $text !== '') { $wide($text); }
    if ($do === 'other') { $rest = array_values(array_filter(chat_rank($text, $topics), static fn($r) => $r[0] >= .12 && $r[1]['ask'] !== ($last['ask'] ?? ''))); chat_send($rest === [] ? ['text' => 'Then I do not know it. Try other words, or ask a person.', 'more' => $offer] : ['text' => 'Sorry. Is it one of these?', 'more' => array_map(static fn($r) => $r[1]['ask'], array_slice($rest, 0, 4))]); }
    if ($text === '') { chat_send(['text' => 'Type a question, or choose one.', 'more' => $start]); }
    if ($ai !== null && in_array($text, $x['ideas'], true)) { $wide($text); }
    // The assistant asked for a name or number: this is the answer, unless it is plainly a new question.
    if (isset($x['tasks'][$want])) {
        if (preg_match('~^(cancel|stop|never ?mind|forget it|no|none|exit|quit)( thanks?| thank you)?$~u', $plain)) { chat_send(['text' => 'All right. What else can I do?', 'more' => $start]); }
        if (!isset($named[$text]) && !str_ends_with($text, '?') && preg_match('~^(how|why|what|who|where|when|which|is|are|do|does|can|show|find|calculate|help|deposit|withdraw(al)?|repay(ment)?|statement|apply|open|close) ~u', $plain . ' ') !== 1) { chat_send($x['tasks'][$want]($text)); }
    }
    if (preg_match('~^(hi|hello|hey|good (morning|afternoon|evening|day)|greetings|maakye|maaha|maadwo|akwaaba|ete sen)\b[\w ]{0,20}$~u', $plain) && chat_words($plain) !== [] && count(explode(' ', $plain)) < 5) { chat_send(['text' => $x['hello'], 'todo' => $x['todo'](), 'more' => $start]); }
    if (preg_match('~^((ok(ay)?|thanks?|thank you|medaase|bye|goodbye)\b[\w ]{0,25}|(great|good|nice|perfect)( \w+)?)$~u', $plain) && count(explode(' ', $plain)) < 6) { chat_send(['text' => 'You are welcome. Ask me anything else' . ($ai === null ? ' about KUDIX' : '') . '.']); }
    if (preg_match('~^(what (is|s)|whats|anything|is anything|show( me)?) ?(waiting|(my )?(to ?do|tasks?)( list)?|left)( for me)?( today| now)?$|^my (to ?do|tasks?)( list)?$|^what (should|must|do) i (do )?(now|next|today|first)$~u', $plain)) { $todo = $x['todo'](); chat_send($todo === [] ? ['text' => 'Nothing is waiting for you now.', 'more' => $offer] : ['text' => 'This is waiting for you:', 'todo' => $todo]); }
    if (preg_match('~^(please )?(help( me)?|what can (i|you) (do|ask|help|answer)\b.*|what (do|can) you know|menu|options)$~u', $plain)) { $role = $named['What can I do with my role?'] ?? null; chat_send($role !== null ? $role['answer']('') : ['text' => $x['hello'], 'more' => $start]); }
    if (preg_match('~\b(are you|you are) (a |an )?(human|person|robot|bot|ai|real|chatbot)\b|\bwho are you\b|\bwhat are you\b~u', $plain)) { chat_send(['text' => 'I am the KUDIX assistant, a program and not a person. I answer from the rules of this system and from records you may already see. ' . ($ai === null ? '' : 'Other questions are answered by Claude, an AI model of Anthropic, which can be wrong. ') . 'I cannot approve, pay or change anything.', 'more' => $start]); }
    if (!isset($named[$text]) && ($a = chat_sum($text) ?? chat_clock($text, $today)) !== null) { chat_send(['text' => $a]); }
    // "And last month?" goes on with the figure that was just shown.
    $when = chat_period($text, $today); $clean = $when === null ? $text : (string) preg_replace(CHAT_PERIODS, ' today ', mb_strtolower($text));
    if ($when !== null && !empty($last['when']) && array_diff(chat_words($clean), ['today']) === []) { chat_send(chat_answer($last, $text, $today)); }
    // Writing and translating is work for the AI, whatever names or numbers the text holds.
    if ($ai !== null && !isset($named[$text]) && preg_match('~^(please |kindly |can you |could you |help me (to )?)*(write (?!off)|rewrite |draft |compose |translate |reword |proofread )~u', $plain)) { $wide($text); }
    $long = count(explode(' ', $plain));
    if (($a = $x['first']($text)) !== null) { if ($ai === null || empty($a['lost'])) { chat_send($a); } if ($long < 4) { chat_send($a + ['guess' => true]); } }
    // A question that names a period is about a figure that has one.
    if ($when !== null) { foreach ($topics as &$x_t) { if (!empty($x_t['when'])) { $x_t['plus'] = ($x_t['plus'] ?? 0) + .12; } } unset($x_t); }
    $rank = isset($named[$text]) ? [[1, $named[$text]], ...array_filter(chat_rank($text, $topics), static fn($r) => $r[1]['ask'] !== $text)] : chat_rank($clean, $topics); $best = $rank[0][0] ?? 0;
    $near = array_map(static fn($r) => $r[1]['ask'], array_slice(array_filter($rank, static fn($r) => $r[0] >= .22), 0, 3));
    // With the AI at hand, an answer from here must fit nearly the whole question. What something is in general is no question about a page or a figure.
    if ($ai !== null && !isset($named[$text]) && ($long > 1 || $best < .22)) {
        $general = preg_match('~^(what (is|are) an? |define |explain |describe |(what is )?(the )?(meaning|definition) of )|\bmeans?\b|^(write|draft|compose|translate|summari[sz]e|suggest|recommend|compare|imagine)\b~u', $plain) === 1; $top = $rank[0][1]['kind'] ?? '';
        if ($best < .5 || $rank[0][2] < ($top === 'count' ? .6 : .7) || ($general && $top !== 'why')) { if ($best < .5 && $long < 5 && ($a = $x['else']($text)) !== null) { chat_send($a + ['guess' => true]); } $wide($text, $near); }
    }
    if ($best >= .5) {
        $a = chat_answer($rank[0][1], $text, $today);
        $a['more'] ??= array_values(array_map(static fn($r) => $r[1]['ask'], array_slice(array_filter($rank, static fn($r) => $r[0] >= .3 && $r[1]['ask'] !== $rank[0][1]['ask']), 0, 2))); if (!isset($named[$text])) { $a['guess'] = true; } chat_send($a);
    }
    if (($a = $x['else']($text)) !== null) { chat_send($a); }
    if ($best >= .22) { chat_send(['text' => 'I am not sure what you mean. Is it one of these?', 'more' => $near]); }
    chat_send($x['help'] + ['more' => $offer]);
}
// KUDIX:BLOCK CHAT END

// KUDIX:BLOCK AI START
// Answers to any question, on any subject, by Claude, the AI model of Anthropic. It works only when the platform team has entered a key and switched it on.
//
//  * What KUDIX knows itself, such as figures, customers and tasks, is answered on this server and never sent.
//  * Sent are the question, the last few general questions with their answers, and the help texts of KUDIX that this person may see. No record, balance or report is ever sent.
//  * Phone, account and ID numbers, email addresses and the full names of customers are taken out of the question first.
//  * The answer is shown as plain text. It can start nothing in KUDIX.

// Model => [name, description, whether the service may pass a declined question to another Claude model].
const AI_MODELS = ['claude-opus-5-6' => ['Claude Opus 5.6', 'the best answers', true], 'claude-sonnet-5-6' => ['Claude Sonnet 5.6', 'good answers for about half the price', true], 'claude-haiku-5-5' => ['Claude Haiku 5.5', 'short, simple answers for the lowest price', false]];
const AI_AREAS = ['platform' => 'The platform team', 'tenant' => 'Staff of institutions'];
const AI_START = ['assistant_on' => '0', 'assistant_key' => '', 'assistant_model' => 'claude-opus-5-6', 'assistant_web' => '1', 'assistant_areas' => 'platform,tenant', 'assistant_person_limit' => '30', 'assistant_day_limit' => '500'];

/** The saved settings. The key stays encrypted here. */
function ai_settings(): array { return array_filter(q("SELECT setting_key, setting_value FROM platform_settings WHERE setting_key LIKE 'assistant\\_%'")->fetchAll(PDO::FETCH_KEY_PAIR), static fn($v) => $v !== null && $v !== '') + AI_START; }
/** The key in readable form, or null. It is never shown, logged or sent anywhere but to the service. */
function ai_key(array $set): ?string { if ($set['assistant_key'] === '') { return null; } try { return decrypt_secret($set['assistant_key'], 'assistant'); } catch (RuntimeException) { kudix_log('warning', 'The saved key of the assistant cannot be read'); return null; } }
/** Whether general questions can be answered in this area. */
function ai_on(array $set): bool { return $set['assistant_on'] === '1' && $set['assistant_key'] !== '' && in_array(KUDIX_PORTAL, explode(',', $set['assistant_areas']), true); }
/** General questions asked today: [by this person, by everyone]. */
function ai_used(): array
{
    $a = $GLOBALS['kudixAccount']; $r = one("SELECT COUNT(*) AS n, COALESCE(SUM(actor_type = ? AND actor_id = ?), 0) AS mine FROM audit_logs WHERE action = 'assistant.asked' AND created_at >= UTC_DATE()", [KUDIX_ACCOUNT_TYPE, $a['id']]); return [(int) $r['mine'], (int) $r['n']];
}
/** Takes numbers and addresses that point to a person out of a text, and the given names. $kept remembers which name each mark stands for, so that the person reads the name again in the answer. */
function ai_mask(string $text, array $names = [], array &$kept = []): string
{
    usort($names, static fn($a, $b) => mb_strlen($b) <=> mb_strlen($a)); foreach ($names as $n) { $text = (string) preg_replace_callback('~(?<!\p{L})' . preg_replace('~\s+~u', '\s+', preg_quote(trim($n), '~')) . '(?!\p{L})~iu', static function (array $m) use (&$kept): string { $at = array_search(mb_strtolower($m[0]), array_map('mb_strtolower', $kept), true); if ($at === false) { $kept[$at = '[customer' . ($kept === [] ? '' : ' ' . (count($kept) + 1)) . ']'] = $m[0]; } return $at; }, $text); }
    return (string) preg_replace(['~[^\s@<>]+@[^\s@<>]+\.[a-z]{2,}~iu', '~\bGHA[- ]?\d{6,}[- ]?\d?\b~i', '~(?<![\d.,])(?:\+|00)?233[ -]?\d{2}[ -]?\d{3}[ -]?\d{4}(?!\d)~', '~(?<![\d.,])0[25]\d[ -]?\d{3}[ -]?\d{4}(?!\d)~', '~\b[A-Z]{0,4}-?\d{10,}\b~i'], ['[email]', '[ID number]', '[phone number]', '[phone number]', '[number]'], $text);
}
/** Sends one request. Returns [status or 0, answer as array or null, answer as it came]. */
function ai_call(string $key, array $body, int $seconds = 60): array
{
    // Only the tests on this computer use another address.
    $own = $GLOBALS['config']['assistant_address'] ?? null; $test = !$GLOBALS['isProduction'] && is_string($own) && preg_match('~^http://127\.0\.0\.1:\d+$~', $own) === 1;
    $head = ['Content-Type: application/json', 'anthropic-version: 2026-10-21', 'x-api-key: ' . preg_replace('/\s/', '', $key)]; if (isset($body['fallbacks'])) { $head[] = 'anthropic-beta: server-side-fallback-2026-07-01'; }
    $c = curl_init(($test ? $own : 'https://api.anthropic.com') . '/v1/messages'); $got = '';
    $o = [CURLOPT_POST => true, CURLOPT_POSTFIELDS => json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE), CURLOPT_HTTPHEADER => $head, CURLOPT_FOLLOWLOCATION => false, CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_TIMEOUT => $seconds, CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_PROTOCOLS => $test ? CURLPROTO_HTTP : CURLPROTO_HTTPS, CURLOPT_WRITEFUNCTION => static function ($c, string $part) use (&$got): int { if (strlen($got) + strlen($part) > 8388608) { return 0; } $got .= $part; return strlen($part); }];
    if (!$test && (string) ini_get('curl.cainfo') === '' && defined('CURLSSLOPT_NATIVE_CA')) { $o[CURLOPT_SSL_OPTIONS] = CURLSSLOPT_NATIVE_CA; }
    curl_setopt_array($c, $o); curl_exec($c); $no = curl_errno($c); $status = $no === 0 ? (int) curl_getinfo($c, CURLINFO_RESPONSE_CODE) : 0; curl_close($c); $a = json_decode($got, true); $a = is_array($a) ? $a : null;
    if ($status !== 200) { kudix_log('warning', 'Assistant service: ' . ($no !== 0 ? curl_strerror($no) : "status $status, " . (string) ($a['error']['type'] ?? 'no reason'))); }
    return [$status, $a, $got];
}
/** The words of an answer: [text, sources as [title, address]]. */
function ai_words(array $content): array
{
    // What is said before a search or before another model took over is not part of the answer.
    $from = 0; foreach ($content as $n => $b) { if (str_ends_with((string) ($b['type'] ?? ''), '_tool_result') || ($b['type'] ?? '') === 'fallback') { $from = $n + 1; } } $text = ''; $from_web = [];
    foreach (array_slice($content, $from) as $b) { if (($b['type'] ?? '') !== 'text') { continue; } $text .= (string) ($b['text'] ?? ''); foreach ((array) ($b['citations'] ?? []) as $x) { $u = (string) ($x['url'] ?? ''); if (preg_match('~^https?://[^\s"<>]+$~i', $u) && count($from_web) < 5) { $from_web[$u] ??= [mb_substr(trim((string) ($x['title'] ?? '')) ?: (string) parse_url($u, PHP_URL_HOST), 0, 90), $u]; } } }
    // The window shows plain text, so signs of Markdown are taken out.
    $text = (string) preg_replace(['~\r~', '~^\s{0,3}#{1,6}\s+~mu', '~\*\*(.+?)\*\*~su', '~__(.+?)__~su', '~`{1,3}~', '~\[([^\]\n]+)\]\((https?://[^)\s]+)\)~u', '~^\s*[-*]\s+~mu', '~^\s*-{3,}\s*$~mu', '~\n{3,}~'], ['', '', '$1', '$1', '', '$1 ($2)', '• ', '', "\n\n"], $text);
    return [trim($text), array_values($from_web)];
}
/** What the model is told about its work and about KUDIX. It is the same for everyone with the same rights, so the service can keep it ready. */
function ai_brief(array $topics): string
{
    $who = ['platform' => 'someone of the KUDIX platform team, which runs the system for many institutions', 'tenant' => 'a member of staff of a savings, susu or microfinance institution'][KUDIX_PORTAL]; $help = '';
    foreach ($topics as $t) { $a = $t['say'] ?? $t['answer']; $help .= 'Q: ' . $t['ask'] . "\n" . (is_string($a) ? "A: $a" : (is_array($a) ? 'A: ' . ($a['text'] ?? '') . implode('', array_map(static fn($x) => ' ' . $x, $a['list'] ?? [])) . (($a['links'] ?? []) !== [] ? ' Page: ' . implode(', ', array_column($a['links'], 0)) . '.' : '') : 'A: KUDIX works this out from its records when exactly this is asked.')) . "\n"; }
    return "You are the KUDIX assistant, in a small chat window inside KUDIX Micro Banking, a system that microfinance, savings and susu institutions in Ghana work with. You are talking with $who.\n\n"
        . "Answer any question they ask, on any subject: how KUDIX works, banking and accounting, calculations, letters and messages, languages, general knowledge, or everyday matters. A question does not have to be about KUDIX.\n\n"
        . "How to write: the window is narrow and shows plain text only, so use no Markdown, tables or headings. Start with the answer in one or two sentences. Then explain it well: why it is so, the steps in their order, and a short example with figures in cedis when that helps. Most explanations need 120 to 350 words; a greeting, a date or a simple fact needs one line. Put list items on lines that start with \"- \". Write in the language they write in, in plain words. Amounts are in Ghana cedis unless they say otherwise.\n\n"
        . "What you cannot see: you have no access to the records of KUDIX. Customers, accounts, balances and totals are not visible to you, and you cannot record, approve or change anything. Before a question reaches you, names and numbers of customers are replaced by marks such as [customer] or [number]. Use such a mark as it is where the name belongs, for example in a letter; KUDIX puts the name back. When they want a figure or a record, say where KUDIX shows it instead of guessing.\n\n"
        . "Questions about using KUDIX: rely on the help between the <help> tags. If it does not cover the question, say so and suggest asking their administrator or KUDIX support; do not make up menus, fees or rules. You do not know the interest rates, charges or policies of their institution.\n\n"
        . "Law, tax, banking rules, health and investments: give general information and say who can confirm it for their case. Do not say that KUDIX is approved or licensed by any authority. Never ask for a password, PIN or code, and if someone else asks them for one, tell them not to give it.\n\n"
        . "When a question from the help would give them what they need, end with one or two lines of the form \"ASK: \" followed by that question exactly as it is written after \"Q: \". KUDIX turns such a line into a button.\n\n<help>\n$help</help>";
}
/** The function that answers general questions, or null when that is switched off here. $names gives the customers named in a text, whose names must not leave the server. */
function ai_for(array $topics, callable $names): ?callable { return ai_on(ai_settings()) ? static fn(string $text): array => ai_answer($text, $topics, $names($text)) : null; }
function ai_answer(string $question, array $topics, array $names): array
{
    $set = ai_settings(); [$mine, $all] = ai_used(); $known = array_column($topics, 'ask'); $sorry = static fn(string $t): array => ['text' => $t];
    if ($mine >= (int) $set['assistant_person_limit']) { return $sorry("You have asked as many general questions as one person may ask in a day ($mine). Questions about KUDIX still work."); }
    if ($all >= (int) $set['assistant_day_limit']) { return $sorry('The general questions for today are used up. Questions about KUDIX still work.'); }
    $key = ai_key($set); $model = isset(AI_MODELS[$set['assistant_model']]) ? $set['assistant_model'] : AI_START['assistant_model']; if ($key === null) { return $sorry('General questions cannot be answered at the moment. Questions about KUDIX still work.'); }
    $kept = $_SESSION['ai_names'] ?? []; $ask = ai_mask($question, $names, $kept); $talk = []; foreach ($_SESSION['ai_talk'] ?? [] as [$x, $y]) { $talk[] = ['role' => 'user', 'content' => $x]; $talk[] = ['role' => 'assistant', 'content' => $y]; } $talk[] = ['role' => 'user', 'content' => $ask];
    $body = ['model' => $model, 'max_tokens' => 8000, 'output_config' => ['effort' => 'medium'], 'messages' => $talk, 'system' => [['type' => 'text', 'text' => ai_brief($topics), 'cache_control' => ['type' => 'ephemeral']], ['type' => 'text', 'text' => 'Today is ' . (new DateTimeImmutable('now', new DateTimeZone($GLOBALS['kudixTimezone'] ?? 'Africa/Accra')))->format('l j F Y') . '. They are in Ghana.']]];
    if (AI_MODELS[$model][2]) { $body['fallbacks'] = 'default'; } if ($set['assistant_web'] === '1') { $body['tools'] = [['type' => 'web_search_20260318', 'name' => 'web_search', 'max_uses' => 3, 'user_location' => ['type' => 'approximate', 'country' => 'GH', 'timezone' => 'Africa/Accra']]]; }
    // Other pages of this person must not wait for the answer, so the session is let go in the meantime.
    session_write_close(); set_time_limit(120); $until = microtime(true) + 75; $use = ['in' => 0, 'out' => 0, 'searches' => 0]; $content = [];
    for ($n = 0; $n < 3; $n++) {
        [$status, $a, $raw] = ai_call($key, $body, max(5, (int) ($until - microtime(true)))); $u = $a['usage'] ?? []; $use['in'] += (int) ($u['input_tokens'] ?? 0) + (int) ($u['cache_read_input_tokens'] ?? 0) + (int) ($u['cache_creation_input_tokens'] ?? 0); $use['out'] += (int) ($u['output_tokens'] ?? 0); $use['searches'] += (int) ($u['server_tool_use']['web_search_requests'] ?? 0);
        $stop = $status === 200 ? (string) ($a['stop_reason'] ?? '') : 'error'; $part = is_array($a['content'] ?? null) ? $a['content'] : []; $content = [...$content, ...$part]; if ($stop !== 'pause_turn' || $until - microtime(true) < 10) { break; } $body['messages'][] = ['role' => 'assistant', 'content' => json_decode($raw)->content]; // a long search goes on where it stopped, with its first part exactly as it came
    }
    [$text, $web] = $stop === 'refusal' || $stop === 'error' ? ['', []] : ai_words($content); $good = $text !== '';
    // The record says that a question was sent and what it cost, never what was asked.
    audit('assistant.asked', $good ? 'success' : 'failed', ['after' => ['model' => (string) ($a['model'] ?? $model), 'tokens_in' => $use['in'], 'tokens_out' => $use['out'], 'searches' => $use['searches']] + ($good ? [] : ['why' => $stop === 'error' ? "status $status" : $stop])]);
    if ($stop === 'refusal') { return $sorry('I cannot help with that question. Try to ask it in another way, or ask me something else.'); }
    if (!$good) { return ['text' => 'I cannot reach the service for general questions at the moment. Try again in a minute. Questions about KUDIX still work.', 'more' => [['Try again', $question]], 'retry' => true]; }
    $more = []; $text = trim((string) preg_replace_callback('~^\s*ASK:\s*(.+?)\s*$~miu', static function (array $m) use (&$more, $known): string { foreach ($known as $k) { if (mb_strtolower(rtrim($k, '?')) === mb_strtolower(rtrim($m[1], '?. '))) { $more[$k] = $k; } } return ''; }, $text));
    if ($stop === 'max_tokens') { $text .= "\n\n(This answer was too long and is cut off here. Ask me to go on.)"; }
    if (session_status() !== PHP_SESSION_ACTIVE) { session_start(['save_path' => $GLOBALS['sessionDir'], 'use_strict_mode' => true, 'use_only_cookies' => true]); } if (isset($_SESSION['auth_token'])) { $_SESSION['ai_talk'] = array_slice([...$_SESSION['ai_talk'] ?? [], [$ask, mb_substr($text, 0, 4000)]], -6); $_SESSION['ai_names'] = array_slice($kept, 0, 50, true); }
    return ['text' => strtr($text, $kept), 'sources' => $web, 'more' => array_slice(array_values($more), 0, 2), 'ai' => true];
}
// KUDIX:BLOCK AI END

/** The steps of a task, by its name in the task list. */
const ASSIST_STEPS = [
    'Add a new customer' => ['Fill in name, date of birth, ID type and number, and phone. The number of the ID is checked, so that nobody is registered twice.', 'Add the address, one next of kin and a guarantor. The guarantor and their picture can also be added later, but a loan cannot be sent for approval before that.', 'Choose the area. Its officer is chosen for you.', 'Tick that the customer agrees that you keep their data. Tick the birthday SMS only if they want it.', 'Press Register customer. KUDIX gives the customer number and opens the two accounts: loan repayment (starts with 1) and guaranteed fund (starts with 2).', 'Then open KYC on the customer\'s page, upload the ID document and press Approve KYC.'],
    'Bring in many customers from Excel' => ['Download the example file on that page and fill one customer per row.', 'Choose the file and read it. KUDIX checks every row first and tells you what is wrong in which row.', 'Correct the file and read it again until all rows are fine, then confirm. Nothing is saved before you confirm.'],
    'Check a customer\'s balance' => ['Type the name, phone or any account number.', 'You see the guaranteed fund, the loan, what is due and whether anything is late.', 'Choose two dates to list every entry between them.'],
    'Reconcile a customer\'s balance with their card' => ['Find the customer and choose the dates of the card.', 'Compare line by line: date, amount and receipt number.', 'A receipt that is missing in KUDIX was never entered: enter it under Deposit today.', 'An entry that is not on the card belongs to someone else: reverse it on the same day, or ask the General Manager to transfer it after the day is closed.'],
    'Add or change the guarantor of a customer' => ['Open the customer and go to Guarantors.', 'Press Add a guarantor and enter the full name, the relationship, the house or area, an ID and a picture.', 'Someone who no longer guarantees is removed there. Loans already paid out keep the guarantor they were approved with.'],
    'Correct or update a customer' => ['Open the customer, then Edit details, change what is wrong and press Save details.', 'The change is recorded with your name, the time, and the value before and after.'],
    'Add a photo or ID document' => ['Open the customer, then KYC, and choose the document type.', 'Choose a clear picture or PDF of up to 5 MB and save it.', 'Then press Approve KYC if everything matches the person.'],
    'Approve a customer\'s KYC' => ['Compare the picture and the ID number with the document.', 'Check the address, next of kin and the consent.', 'Press Approve KYC. If something is wrong, send it back and write what is missing.'],
    'Create a group' => ['Enter the name of the group, its phone number, address and area.', 'Save it, then open the group and add its members. Each member must be a customer already.', 'Choose the leader and the other roles under Change roles.'],
    'Add or remove group members' => ['Open the group, press Find customer under Add a member and choose the person.', 'To take someone out, press Remove beside the name. This is refused while the member still owes on a loan of the group.'],
    'Apply for a group loan' => ['Check first that no member has a running loan or application. One is enough to stop the group.', 'Take the processing and application fee into the group\'s loan repayment account.', 'Take each borrowing member\'s guaranteed fund into the member\'s own account.', 'Choose the product and the term, then enter an amount for each member who borrows. Members can have different amounts.', 'Send it for approval. Each member then has a loan of their own.'],
    'See what each group member owes' => ['Open the group. Beside every member stand the loan, what was repaid, what is still owed and what is late.', 'The total of the group stands below.'],
    'Take the processing and application fee' => ['Find the customer or the group under Deposit.', 'Enter the amount in the fee box, count the cash and save. It goes to the loan repayment account.', 'Give the receipt. One fee is good for one application.'],
    'Start a new loan application' => ['Check that the customer has no other loan or application. Only one at a time is allowed.', 'Check that the fee is paid and that the guaranteed fund is large enough. Reconcile shows it in green or red.', 'Choose the product, enter the amount, the interest rate when the product has none of its own, how often the customer pays, the number of months, and what the loan is for.', 'KUDIX fills in the repayment start date, two weeks after the application, the end date and the number of instalments. If you enter what the customer can pay each time, KUDIX works out the instalments from the loan and its interest.', 'Look at the instalments that KUDIX shows, save, and press Submit application on the next page.', 'The General Manager or the accountant then approves or refuses it.'],
    'Check and send in an application' => ['Open the application and read Checks. A red line must be solved first.', 'Press Submit application. After that the amount can no longer be changed, unless it is returned to you.'],
    'Approve or refuse a loan application' => ['Open the application and read the request, the checks, the guarantor and the credit history of the customer.', 'Press Approve, Return for changes with what is missing, or Reject with the reason. When you approve you can lower the amount.', 'You cannot approve an application you made yourself.', 'After approval the loan waits under Loans ready to pay out.'],
    'Pay out an approved loan' => ['The General Manager and the accountant open Loans, then Disbursement, and press Pay out. Officers do not pay out loans. The day must be open, and for cash from a till also that till.', 'Choose where the money comes from: your till, the vault or a bank account. Check the name and ID of the person who receives it.', 'Count the cash with the customer and save. The customer receives the full amount, because the fee was paid before.', 'Print the agreement and the schedule and let the customer sign.', 'The person who approved the loan cannot also pay it out.'],
    'Take a loan repayment' => ['Type the account number, name or phone and choose the customer.', 'Enter what they pay in the loan box. The guaranteed fund box is beside it, so one visit gives one entry for both.', 'Count the cash, save, and give the receipt.', 'KUDIX pays penalties, fees and interest first and then the loan itself, in the order set in the loan product. Oldest instalment first.'],
    'See the credit history of a customer' => ['Open the customer, then Credit history.', 'Look at the instalments paid on time, the longest delay, the penalties, and whether the guaranteed fund had to pay.', 'Open Instalments under a loan to see each date.'],
    'Check PAR and see late customers' => ['The table shows for every officer how much is lent, how much is late, and PAR.', 'Open an officer to see the late customers, the longest overdue first.', 'Open a loan and record a call or visit under Follow-up.'],
    'Record a call or visit to a late customer' => ['Open the loan, then Follow-up, then Record a call or visit.', 'Choose what was done and the outcome. Enter the amount and the date if the customer promised something.', 'Write the next step and its date, so that a colleague can go on where you stopped.'],
    'Print a loan agreement or schedule' => ['Open the loan and press Agreement, or Schedule of repayments.', 'Press Print. Choose Save as PDF in the print window if you want a file.'],
    'Open the tills of the officers' => ['Look at the date first. Tills open for the present business date.', 'Press Open till beside one officer, or Open all tills.', 'Each till starts with the cash that was left in it. The officer gets a notice.', 'If the officer needs change, move cash from the vault to the till.'],
    'Count and close a till' => ['Confirm the cash of every officer first. It goes into the vault, and the till is then empty.', 'An empty till needs nothing more: it closes together with the day.', 'A till that still holds cash stands under Finish these first. Count the cash, enter it and press Close till. Nobody closes their own till.', 'If the count differs, somebody else looks at the difference under Tills.'],
    'Pay back guaranteed fund to a customer' => ['Find the guaranteed fund account. KUDIX refuses it when the customer still has a loan to pay.', 'Enter the amount and send it. The General Manager gets the request.', 'After the approval press Pay under Your requests and give the cash. An officer pays from the till, the accountant from the vault.', 'Print the receipt and let the customer sign.'],
    'Close my till' => ['Give the cash to the accountant and wait until they confirm it.', 'Count what is left in the drawer, enter it and press Close till.', 'If it differs, count again. If it still differs, write why. A supervisor looks at it.'],
    'Take a guaranteed fund deposit' => ['Type the account number, name or phone and choose the customer.', 'Enter the amount in the guaranteed fund box, count the cash and save.', 'Give the receipt. It counts at once, without approval.'],
    'See what each officer entered (call over report)' => ['Look at the totals of the officers above and at the table below. Choose an officer to see only their entries.', 'Read each entry aloud while the officer checks the receipt: name, account number and amount.', 'A wrong entry is reversed at once with Reverse.', 'When cash and total agree, the accountant presses Confirm cash.'],
    'Reverse my wrong entry of today' => ['Find the entry and press Reverse beside it, then say what was wrong.', 'It stops counting at once. Then enter the right one under Deposit.', 'This works until the day is closed, also when the cash is already in the vault.'],
    'Reverse a wrong entry of an officer' => ['Choose the officer, find the entry and press Reverse beside it.', 'Say what was wrong. The officer gets a notice.', 'It works until the day is closed. It does not matter whether the till is open or the cash is already in the vault. After day close the General Manager transfers the entry.'],
    'Reconcile guaranteed fund deposits and loan repayments' => ['Choose the date and, if you like, an officer.', 'Compare each entry with the receipt and tick it.', 'Mark the ticked ones as checked, or report a problem with one of them.'],
    'Pay off a loan from the guaranteed fund' => ['Find the loan. The page shows what finishing it costs today and how much the guaranteed fund can pay.', 'If the fund is enough, press Ask to pay off. If it is short, ask for what is there and take the rest in cash under Deposit.', 'The General Manager approves it. Then the guaranteed fund and the loan go down by the same amount, and no cash moves. When the General Manager enters it, it counts at once.', 'Then press New loan application. A new loan needs its own share in the guaranteed fund first.'],
    'Receive the cash of an officer and confirm it' => ['Count the cash of the officer in front of them.', 'Compare it with the total of that officer in the call over.', 'Equal: press Confirm cash. The cash goes into the vault.', 'Not equal: look for a wrong or missing entry first. If cash is really missing, only the General Manager can press Cash is short, with a reason.'],
    'Move cash between bank, vault and till' => ['Choose from where to where, enter the amount and say what it is for. The page shows what will change.', 'Someone else approves it. The amount is then set aside.', 'Record that the cash was sent. For the bank, add the number, date and picture of the bank slip.', 'The other side counts the cash and confirms it. Only then the books change.'],
    'Approve, send or receive a cash transfer' => ['Open Vault. The first list shows every transfer that waits, yours first.', 'Press the button at the end of the line.', 'You cannot approve a transfer you asked for, or receive cash you sent.'],
    'Count a vault or a till' => ['Press New count and choose the vault or till. A till is counted while it is open.', 'Enter how many of each note and coin there are.', 'The system compares the total with the books. If it differs, count again, then write what you found and save.', 'The difference is then looked into under Cash differences.'],
    'Settle a cash shortage or overage' => ['The officer writes what they know about it.', 'The accountant writes what was checked, and proposes what should become of it.', 'The General Manager decides. The entry in the books is made by itself.', 'Nothing is ever taken from a salary by the system.'],
    'Ask the vault for cash, or return cash' => ['Open Move cash in or out of the till, near the bottom of My till.', 'Enter the amount and what it is for. Someone else approves it.', 'When you receive cash, count it and press Receive. When you return cash, press Send after the approval.'],
    'Move a wrong entry to the right account after the day is closed' => ['Enter the name the money was entered for, or the receipt number.', 'Choose the entry, then the right account number, and write the reason.', 'Both accounts are corrected with today\'s date. The old entry stays visible with a note.'],
    'Close the business day' => ['Step 1: count and confirm the cash of every officer.', 'Step 2: close every till that is still open.', 'Step 3: point at the next business date, choose the day in the calendar and press Close day. Saturdays and Sundays are red. Choose one only if you work on that day.', 'KUDIX then counts interest, marks late loans, adds penalties, and compares all records with the ledger.', 'A closed day cannot be opened again. The Deposit page, the call over and the dashboards start empty for the new day.'],
    'See profit, assets and what is left to do' => ['At the top stand income, expenses and profit of the period, then what you own and owe.', 'Below stands what is left to do, such as entries that wait or a month to close.'],
    'Record an accounting entry' => ['Choose the date and say what the entry is for.', 'Add at least two lines. The total of the debits must equal the total of the credits.', 'Many lines can be read from an Excel file. The example file shows the headings.', 'Send it for approval. It counts only after another person approves it.'],
    'See the balance sheet or income statement' => ['Choose the statement and the dates, and a branch if you want only one.', 'Press a figure to see the entries behind it.', 'Print it or download it for Excel.'],
    'Pay staff salaries' => ['Open Accounts, then Salaries. Add each staff member once, with the monthly pay. SSNIT and tax are amounts that you type.', 'The accountant presses Send for approval for the month.', 'The General Manager approves it under Approvals.', 'The accountant presses Pay and chooses the bank or the vault. After that each person has a payslip to print. For several months, choose the person, the first and the last month under Payslips of.'],
    'Record an expense' => ['Choose the category, say what it is for and enter the full bill, including tax.', 'Add a picture of the bill.', 'Send it for approval. It is paid from the vault, petty cash or the bank, and enters the books by itself.'],
    'Match a bank statement' => ['Open the bank account and start a new statement with its date and closing balance.', 'Tick every line that is on the statement and also in KUDIX.', 'What is only on the statement, such as bank charges, is entered in the books first.', 'Finish when the difference is zero.'],
    'Close a month or year' => ['First close the business day of the last day of the month.', 'Open the month and press Stop ordinary entries. Only adjustments can go in from then on.', 'Read Before you close. A line marked Must be done stops you.', 'Press Close the period. A closed month cannot be opened again.', 'For the last month of the financial year use the year closing instead: all income and expenses go to zero and the profit goes to retained earnings, after another person approves it.'],
    'Print or download a report' => ['Choose the report, then the dates, the branch or the officer.', 'Press Print, or Excel to work with the figures in a sheet.'],
    'Create an officer account' => ['Enter the name, phone number, ID type and ID number, and add the passport picture.', 'Choose the role Officer.', 'Choose one of their names as username, and type a password for them.', 'Choose the branch and the areas of the officer.', 'Enter the largest loan the officer may pay out in cash. This also makes the till.', 'Tell them the email address of the institution, the username and the password.'],
    'Add an area and choose its officer' => ['Press Add an area, enter its name and branch, and choose the officer.', 'To hand an area to another officer, open it and change the officer. The customers go with it.'],
    'Add a staff member' => ['Enter the name, phone number, ID type and ID number, and add the passport picture.', 'Choose the role. The person can open only the pages of that role.', 'Choose one of their names as username, and type a password for them.', 'Tell them the email address of the institution, the username and the password. At the first sign-in they choose a password of their own.'],
    'Give someone another role' => ['Open the staff member, choose the role and save.', 'It counts from their next page.'],
    'Unlock a staff member or reset their password' => ['Open the staff member.', 'Choose Set a new password, type it twice and tell the person.', 'They are signed out, and choose a password of their own at the next sign-in. Everybody changes their password every three months.'],
    'Change the warning for very large amounts' => ['Open Rules and go to Large amounts.', 'Enter the amount above which KUDIX asks again. An empty box means no warning.', 'Press Save. It counts at once for everybody. The warning blocks nothing: it shows the amount in words, so that one zero too many is noticed.'],
    'Add a branch' => ['Enter the name, a short code and the address.', 'Then give staff access to it, add its areas, its vault and its tills.'],
    'Change what a role may do' => ['Open the role and tick or untick its rights.', 'Beside each right choose how far it reaches: own records, own branches or the whole institution.', 'Save. It counts for everyone with this role from their next page.'],
    'Change limits and approval rules' => ['Open the part you want to change, such as company, logo, sign-in or approvals.', 'Change the value and save. Who changed it is recorded.'],
    'Choose which SMS go out' => ['KUDIX connects the SMS service for every institution, so there is no key to enter.', 'Your own institution\'s name stands as the sender. The page shows how it will look.', 'Switch the birthday wishes on or off and change their words.'],
    'See who changed what' => ['Choose the dates, the person or the kind of action.', 'Open a line to see the values before and after.', 'Nobody can change or delete this log.'],
    'Ask KUDIX for help' => ['Write what you did, what you saw and what you expected, with the receipt or account number.', 'Never send a password. The answer appears on the same page.'],
];
/** What more there is to say about a question: examples, reasons and advice. */
const ASSIST_MORE = [
    'What is the guaranteed fund?' => ['Example: the loan is GHS 5,000 and the percentage is 10. The customer needs GHS 500 in the guaranteed fund before the application can be sent.', 'It belongs to the customer. For the institution it is a debt, not income.', 'While the loan runs, the part that secures it cannot be paid back.', 'It protects both sides: the customer borrows with less risk, and the institution loses less if something goes wrong.'],
    'How many loans can a customer have at once?' => ['This holds for customers, for groups and for every member of a group.', 'As long as anything is owed on a loan, no new application is accepted, however large the guaranteed fund is.', 'Pay the loan off completely, also penalties. Then the next application can start on the same day.', 'A loan cannot be made larger while it runs.'],
    'Who approves a loan?' => ['Step 1: the officer applies and submits.', 'Step 2: the General Manager or the accountant looks at the checks, the guarantor and the credit history, and decides.', 'Step 3: another person pays it out. This way no one can lend money alone.'],
    'How does a group loan work?' => ['Example: three members borrow GHS 1,000, 2,000 and 3,000. The group applies once for GHS 6,000, and three loans begin.', 'The fee is paid once, for the total.', 'Each member repays their own loan. The group page shows who is behind.'],
    'How do I move money that went into the wrong account?' => ['Example: GHS 100 went to Ama instead of Akua yesterday. The General Manager transfers it: Ama goes down by 100, Akua goes up by 100, and both statements show why.', 'To look at it later, open Reconcile for Ama or for Akua: under Wrong entries moved stand the date, both customers, the amount and the reason.'],
    'What do the account numbers mean?' => ['At Deposit the number decides where the money goes: a number that starts with 1 is the loan, one that starts with 2 is the guaranteed fund.', 'The customer number stays the same for life. The loan number is new for every loan.'],
    'Why must someone else approve my entry?' => ['This is called maker and checker. A mistake or a fraud then needs two people instead of one.', 'In your institution loan repayments, guaranteed fund deposits and your own corrections of the same day need no approval. Loans, expenses, accounting entries and guaranteed fund paid back do.'],
    'What do I do after a mistake?' => ['Same day: open Call over, press Reverse beside the entry, and enter the right one.', 'After day close: the General Manager transfers it to the right account.', 'Tell the customer and give a new receipt. Never correct it by entering a second wrong amount.'],
    'What is the call over report?' => ['Reading the entries aloud against the receipts finds a wrong name or a missing zero on the same day, when it is still easy to correct.', 'The total of an officer must equal the cash they bring. More cash means an entry is missing. Less cash means an entry is too high or cash is missing.'],
    'What is a till and what is a vault?' => ['Morning: tills are opened, and cash goes from the vault to a till if the officer needs it.', 'Day: deposits raise the till, loans paid out in cash lower it.', 'Evening: the accountant counts the cash and it goes back to the vault.', 'Every movement is recorded with the names of both people.'],
    'What must the accountant check before closing the day?' => ['Is every receipt of the day entered?', 'Does the cash of each officer equal the total in the call over?', 'Are wrong entries reversed? After the close only the General Manager can move them.', 'Is the next business date right?'],
    'What if cash is short at the end of the day?' => ['Common reasons: a receipt entered with one zero too many, an entry made twice, a payout that was not entered, or wrong change given.', 'If it is found later, the shortage is cleared. If not, your institution decides who bears it.'],
    'What does PAR mean?' => ['Example: GHS 100,000 is lent out in total. One loan with GHS 5,000 still owed is 40 days late. PAR 30 is 5,000 of 100,000, so 5%.', 'The whole amount still owed on the late loan counts, not only the late instalment, because all of it is at risk.', 'To lower it: call on the first day of delay, visit within a week, and check the income of the customer before lending.', 'Many microfinance institutions try to keep PAR 30 below 5%. Your own goal is set by your management.'],
    'What is KYC, and why is it needed?' => ['You need the full name, date of birth, an ID such as the Ghana Card, a photo, the address, the phone number and a next of kin.', 'It protects the institution against false names, and the customer against someone borrowing in their name.', 'Look at the person, the photo and the card together. Check that the card has not expired.'],
    'What should I do with a loan that is late?' => ['Day 1: call. Ask why, and agree on a date.', 'Day 3 to 7: visit the customer, and speak to the guarantor.', 'After that: the General Manager decides on a new schedule, the guaranteed fund or the guarantor.', 'Write every step on the loan. It is the proof if the case goes further.'],
    'What happens when the day is closed?' => ['Dashboards, the Deposit page and the call over show only the present day, so they begin empty.', 'Nothing is lost. The entries stand in Reconcile, in the statements and in the reports.', 'Tills are opened again for the new business date.'],
    'Can customers sign in online?' => ['Give nobody the account of a staff member to look something up.'],
    'Why was I signed out?' => ['Your work that was not saved must be typed again. Entries with a receipt are safe.'],
    'How do I change my password?' => ['Enter the present password, then the new one twice.', 'Use at least 12 characters, for example four words that do not belong together. Do not use it anywhere else.', 'KUDIX asks for a new one every three months.', 'Never tell it to anyone, also not to KUDIX support.'],
    'When do customers get an SMS?' => ['The name of your institution stands as the sender, not KUDIX.'],
    'Why did a customer not get an SMS?' => ['The name of a sender must often be registered with the SMS service first. KUDIX does that for you, so ask KUDIX support if the log says the sender was refused.'],
];
/** Questions about lending, bookkeeping and the daily work: [words, kind, first line, lines, page and its name]. */
const ASSIST_LEARN = [
    'How is the interest of a loan worked out?' => ['interest rate calculate calculation worked instalment repayment example percent monthly', 'why', 'There are two common ways, and the loan product says which one your institution uses. Take GHS 1,000 for 6 months at 3% a month:', ['Flat: interest is always counted on the first amount. 1,000 x 3% x 6 = GHS 180. The customer repays GHS 1,180, or about 196.67 a month.', 'Reducing balance, equal instalments: interest is counted only on what is still owed. The customer pays about 184.60 a month and GHS 107.59 interest in total.', 'Reducing balance, equal principal: the principal part stays the same and the interest falls: 30, 25, 20, 15, 10 and 5, together GHS 105. The first instalment is the largest.', 'The same rate is therefore much dearer when it is flat. Tell the customer the total in cedis, not only the rate.', 'Type "loan calculator" to see it with your own products.'], ['loan_products.php', 'Loan products']],
    'What is the difference between flat and reducing balance?' => ['flat reducing declining balance interest method cheaper difference compare', 'why', 'Flat interest is counted on the whole loan until the end, even when most of it is already repaid. Reducing balance counts interest only on what is still owed.', ['GHS 1,000 for 6 months at 3% a month costs GHS 180 with flat interest, and about GHS 107 with reducing balance.', 'Flat is easy to explain and to check by hand. Reducing balance is fairer to someone who repays early.', 'As a rule of thumb, a flat rate is worth nearly double as a reducing rate.'], []],
    'What happens when a customer pays less or more than the instalment?' => ['partial less more part payment overpay advance extra instalment short', 'why', 'Both are accepted. KUDIX puts every payment on the oldest instalment first.', ['Less: the rest of the instalment stays due. If it is not paid by the due date, it is late, and a penalty can follow after the grace days.', 'More: what is left over pays the next instalments ahead. The customer is then in advance.', 'To finish the whole loan, use Pay off the whole loan today, so that interest is settled by the rule of the product.'], []],
    'How do penalties for late payment work?' => ['penalty late charge fine grace days percent', 'why', 'The loan product sets them: how many grace days, how many percent of the late amount, and a highest amount.', ['Example: 5% with 3 grace days. An instalment of GHS 200 that is 4 days late costs GHS 10 more.', 'It is charged when the day is closed, so it appears on the next business day.', 'A penalty can only be given up with approval and a reason.'], []],
    'How do I decide whether to give a loan?' => ['decide assess know can pay back able afford good risk affordability capacity check income character lending judge', 'why', 'Look at five things, and write down what you saw:', ['Character: did the customer repay earlier loans on time? See Credit history.', 'Capacity: does the income leave enough after food, rent and other debts? As a rule, repayments should stay well below half of what is left.', 'Capital: does the customer have something of their own in the business?', 'Security: the guaranteed fund, and a guarantor who can really pay.', 'Conditions: is it a good season for this trade, and does the length of the loan fit it?', 'Visit the shop or the house once. The final decision belongs to the person who approves.'], []],
    'What is a loan?' => ['loan meaning definition explain', 'why', 'A loan is money that a customer borrows and pays back later, in parts, with interest.', ['Principal: the money the customer receives.', 'Interest: the price for using that money, counted as a percentage.', 'Fees: the processing and application fee, paid before the application.', 'Term: how long the customer has. Instalments: the parts in which it is paid back, for example every week.', 'Example: GHS 1,000 for 5 months at 3% flat a month. Interest is GHS 150, so the customer pays GHS 230 a month and GHS 1,150 in all.', 'A customer has one loan at a time. It must be fully repaid before the next one.'], ['loans.php', 'Loans']],
    'What does a guarantor do?' => ['guarantor promise responsible pay meaning duty person signs', 'why', 'A guarantor promises to pay if the customer does not. Without one, no application can be sent for approval.', ['Choose someone with an income of their own who does not live from the same money as the customer.', 'KUDIX keeps the name, the ID, the address and a picture.', 'Tell the guarantor the amount and the length of the loan before they sign the agreement.'], []],
    'How does a normal day run from morning to evening?' => ['day morning evening routine order whole start finish work process flow', 'why', 'The day has a fixed order:', ['Morning: the General Manager or the accountant opens the tills. Cash goes from the vault to the officers who need it.', 'Day: officers take guaranteed fund deposits and loan repayments under Deposit, register customers and prepare applications. Every payment gets a receipt.', 'Day: the General Manager or the accountant approves loans, and another person pays them out.', 'Evening: call over. Entries are compared with receipts, and wrong ones are reversed.', 'Evening: the accountant counts the cash of every officer and confirms it.', 'Last: the accountant or the General Manager closes the day, and the tills close with it. The next morning begins with empty lists.'], ['day_close.php', 'Day close']],
    'What does each role do?' => ['work role general manager accountant officer work duties difference job who does responsible', 'why', 'There are three roles:', ['Officer: registers customers, takes deposits and repayments, prepares loan applications, and corrects own mistakes of the same day.', 'Accountant: does what an officer does, approves loans, pays them out, opens tills, receives and confirms the cash, records expenses and entries, and closes the day, the month and the year.', 'General Manager: does all that, and also accepts missing cash, approves guaranteed fund paid back and loans paid off from it, moves wrong entries after the day is closed, and manages staff, areas and settings.', 'Nobody approves their own request.'], []],
    'What is a debit and what is a credit?' => ['debit credit accounting double entry meaning difference side bookkeeping', 'why', 'Every entry has two sides that are equal. Debit is the left side and credit is the right side.', ['A debit makes assets and expenses larger. A credit makes debts, capital and income larger.', 'Example 1: a customer pays GHS 100 into the guaranteed fund. Debit cash 100, credit guaranteed fund of customers 100. You have more cash, and you owe the customer more.', 'Example 2: you pay out a loan of GHS 1,000 in cash. Debit loans 1,000, credit cash 1,000.', 'Example 3: the customer repays GHS 200, of which 30 is interest. Debit cash 200, credit loans 170, credit interest 30.', 'KUDIX makes these entries by itself. You write entries only for special cases.'], []],
    'What is a balance sheet?' => ['balance sheet assets liabilities equity own owe meaning statement financial position', 'why', 'It shows on one day what the institution owns and what it owes. Both sides are always equal:', ['Assets: cash in tills and vaults, money in the bank, loans that customers still owe, equipment.', 'Liabilities: money of customers, such as the guaranteed fund, and other debts.', 'Equity: the capital of the owners and the profits that were kept.', 'Assets = liabilities + equity. If more loans go bad, assets shrink and so does equity.'], ['financial_statements.php', 'Financial statements']],
    'What is an income statement?' => ['income statement profit loss expenses revenue earned meaning', 'why', 'It shows for a period what was earned and what was spent:', ['Income: interest, processing fees and penalties.', 'Expenses: salaries, rent, transport, bad loans and so on.', 'Income less expenses is the profit, or the loss.', 'Repaid principal is not income, and a loan paid out is not an expense. Only interest and fees are earned.'], ['financial_statements.php', 'Financial statements']],
    'What is a trial balance?' => ['trial balance debit credit total equal check accounts meaning', 'why', 'It lists every account with its debit or credit balance. The two totals must be equal.', ['If they are equal, every entry had two equal sides. It does not prove that the right account was used.', 'KUDIX refuses an entry that is not equal, so the totals always agree. Look at it before you close a month: a strange balance shows a wrong entry.'], ['financial_statements.php', 'Financial statements']],
    'What is a provision for bad loans?' => ['provision impairment bad debt doubtful loss allowance expected loan classification', 'why', 'Some loans will never be fully repaid. A provision puts part of the profit aside for that, before it happens.', ['Example: a loan of GHS 2,000 is far overdue and you expect to lose half. The provision is GHS 1,000: an expense now, and a lower value of the loans.', 'If the loan is written off later, the provision covers it, and the profit of that year is not hit.', 'The percentages for each class of lateness are decided by your management and the rules for your licence.'], []],
    'What is a write-off?' => ['writeoff bad debt remove loan lost irrecoverable unpaid give up', 'why', 'A write-off takes a loan that will not be repaid out of the assets. The loss stands in the books.', ['The customer still owes the money. What they pay later is recorded as recovered.', 'Try everything else first: calls, visits, a new schedule, the guaranteed fund and the guarantor.', 'It always needs the approval of another person, with a reason.'], []],
    'What is the difference between day, month and year close?' => ['difference day month year closing annual monthly period compare', 'why', 'They protect the figures step by step:', ['Day close: every working day. Cash is confirmed, tills are closed, interest and penalties are counted, and the date moves on.', 'Month close: after the last day of the month is closed. Adjustments are made, then no entry can go into that month any more.', 'Year close: with the last month of the financial year. Income and expenses go to zero, and the profit moves to retained earnings. Another person approves it.', 'None of them can be undone. A mistake found later is corrected with an entry in the open month.'], ['periods.php', 'Close a month or year']],
    'How do I prevent fraud and mistakes?' => ['fraud theft steal cheat prevent protect control safe dishonest security', 'why', 'Simple habits stop most of it:', ['Everyone uses their own account. Nobody shares a password.', 'Every payment gets a receipt while the customer is still there.', 'Do the call over and count the cash every day, not once a week.', 'Let customers compare their card with KUDIX often. Another person than their officer should do it.', 'Watch for many reversals, for shortages of the same person, and for loans whose customers nobody can reach.', 'The audit log shows who did what. Look at it every month.'], ['audit_logs.php', 'Audit log']],
    'Which files can I download for Excel?' => ['excel download export sheet file data list table which spreadsheet', 'why', 'Nearly every list has an Excel button near its top right, for people whose role may download:', ['Customers and groups, with their account numbers.', 'Deposits, loan repayments, the call over and transfers.', 'Loans, applications, late customers and PAR.', 'Tills, vaults, expenses, entries, the chart of accounts and all reports.', 'The file holds what the page shows, so choose the dates or the officer first. Every download is recorded, because it holds data of customers. Keep the file safe and delete it when you no longer need it.'], ['reports.php', 'All reports']],
    'How do I switch to dark mode?' => ['dark light mode theme night black bright colour screen background', 'how', 'Press the moon beside the bell at the top right. The page turns dark, and the moon becomes a sun. Press the sun to go back.', ['This computer remembers your choice. It changes only what you see, not what others see.', 'Receipts and reports always print on white.'], []],
    'I forgot my password. What now?' => ['forgot forgotten password reset link email cannot signin lost', 'how', 'Go to the sign-in page and choose Forgot password.', ['Enter the email address or code of your institution and your username.', 'KUDIX sends a link to your own email address. It works once, for 30 minutes. Look in the spam folder too.', 'Open it and choose a new password. All your open windows are signed out.', 'Nothing arrived? Then no email address is recorded for you. Add it under My security while you are signed in, or ask the General Manager to set a new password for you.'], ['security.php', 'My security']],
    'Where are the entries of earlier days?' => ['yesterday earlier old past entry deposit dashboard page empty disappeared gone history previous list cleared vanished', 'how', 'They are all kept. The dashboards, the Deposit page and the call over show only the present business day, so they begin empty after every day close.', ['One customer: open Reconcile and choose the dates.', 'One receipt: type its number in the search box at the top.', 'All customers: open Reports and choose the report and the dates.'], []],
    'What is inflation?' => ['inflation prices rise economy value cedi', 'why', 'Inflation means that prices rise over time, so the same money buys less.', ['Example: with 20% inflation, a bag of rice that costs GHS 500 today costs about GHS 600 in a year.', 'For a lender it matters: if interest is lower than inflation, the money that comes back buys less than the money that was lent.', 'Customers feel it too. Their stock becomes dearer, so ask whether the old repayment still fits their income.'], []],
    'What is collateral?' => ['collateral security pledge asset land car property', 'why', 'Collateral is something of value that stands behind a loan, such as a vehicle, goods or a guaranteed fund. If the loan is not repaid, it can be used to pay it.', ['A guarantor is not collateral. That is a person who promises to pay.', 'Write down what it is, what it is worth and who holds the papers. Its value should be higher than the loan, because it is often sold for less.'], []],
    'What is liquidity?' => ['liquidity cash enough available run out pay obligations', 'why', 'Liquidity means having enough cash at the right moment.', ['An institution can be profitable and still have no cash, when all its money is lent out.', 'Before paying out loans, look at the vault and the bank, at the repayments expected this week, and at the guaranteed funds that customers may want back.'], []],
    'What is principal, and what is interest?' => ['principal interest meaning part amount borrowed charge', 'why', 'Principal is the money that was lent. Interest is the price for using it.', ['Example: a customer borrows GHS 1,000 and repays GHS 1,180. The principal is 1,000 and the interest is 180.', 'Only the interest is income for the institution. The principal is its own money coming back.'], []],
    'What is depreciation?' => ['depreciation asset wear equipment value vehicle computer spread', 'why', 'Equipment loses value every year. Depreciation spreads its cost over the years in which it is used.', ['Example: a motorbike for GHS 12,000 is used for 4 years. Each year GHS 3,000 is an expense, and its value in the books falls to 9,000, 6,000, 3,000 and 0.', 'The accountant enters it every month or year: debit depreciation, credit the value of the equipment.'], []],
    'What is cash flow?' => ['cash flow profit difference money coming going in out', 'why', 'Cash flow is the money that really comes in and goes out. Profit is income less expenses.', ['They are not the same: a loan paid out is cash out but no expense, and a repayment is cash in but only partly income.', 'A business can fail with a good profit if the cash comes too late. Look at both.'], []],
    'What is the capital of an institution?' => ['capital equity owners money shareholders adequacy own', 'why', 'Capital is the money of the owners, and the profits they left in the institution.', ['It carries the losses. If many loans fail, capital shrinks first, before the money of customers is touched.', 'A licensed institution must keep a minimum. The regulator says how much, so ask your management or the Bank of Ghana for the present figure.'], []],
    'How do I speak with a customer who does not pay?' => ['speak talk customer refuse angry excuse rude negotiate late polite collection', 'why', 'Stay calm and polite, and talk where nobody else can listen.', ['Say the facts: the date, the amount that is late, and what it costs to wait.', 'Ask what happened, and let the person finish. Sickness and a bad market need another answer than unwillingness.', 'Ask for one amount and one date, not for a promise in general. Write both on the loan under Follow-up.', 'Call one day before that date. If it is missed again, visit the customer and speak to the guarantor.', 'Never threaten, shout, or take goods away. It harms the name of the institution and can be against the law.'], []],
    'How do I help a customer to save and to repay?' => ['advice advise help customer budget plan business money manage teach', 'why', 'Help them to set the instalment aside every day, not on the due date. GHS 210 a week is GHS 35 on each of six market days.', ['Keep the money of the business apart from the money of the house.', 'Write down every sale and every purchase, even in a small book.', 'Borrow only for goods that sell faster than the loan runs.', 'Come early if there is trouble. A new plan is easier before the first late day.'], []],
    'What is microfinance?' => ['microfinance finance small poor lending meaning institution susu', 'why', 'Microfinance means small loans, savings and other money services for people and small businesses that ordinary banks often do not serve, such as market traders, farmers and artisans.', ['Loans are small and short, and repaid in small steps, often every day or week.', 'Instead of land or a house, security is a guaranteed fund, a guarantor or a group.', 'It works when the institution knows its customers well and visits them.', 'It earns from interest and fees, and lives from loans that come back.'], []],
    'Why was a loan application refused or returned?' => ['refused returned declined application reason loan why rejected again', 'why', 'Open the application. The reason stands there, with the name of the person who decided.', ['Returned: correct what is asked and submit it again. The fee stays good.', 'Refused: this application is finished, and its fee is used up. A new application needs a new fee.', 'Common reasons: too little income, a weak guarantor, late payments on an earlier loan, or an amount that is too high.', 'Tell the customer the reason kindly, and what they can improve.'], ['loan_applications.php', 'Applications']],
];

$me = require_login(); $t = (int) $me['tenant_id']; $perms = $me['permissions']; $has = static fn(string $m): bool => in_array($m, $me['modules'], true);
$set = one('SELECT currency, currency_decimals, business_date FROM tenant_settings WHERE tenant_id = ?', [$t]); $today = $set['business_date']; $cur = $set['currency']; $dec = (int) $set['currency_decimals'];
$many = static fn(int $n, string $one, string $more): string => number_format($n) . ' ' . ($n === 1 ? $one : $more); $yes = static fn(string ...$codes): bool => array_filter($codes, 'can') !== [];
/** SQL condition and values for the reach of a permission, as on the dashboard. */
$within = static fn(string $scope, string $branch, string $own): array => $scope === 'own' ? ["$own = ?", [$me['id']]] : branch_filter($scope, $branch);
$reach = static fn(string $scope): string => ['own' => 'your own work', 'branch' => 'your branches', 'tenant' => 'the whole institution'][$scope];
$topics = []; $facts = []; $gf = gf_only() && one('SELECT id FROM savings_products WHERE tenant_id = ? AND is_guarantee_fund = 1', [$t]) !== null;
/** Adds a topic whose answer is worked out only when it is asked. With $when, the figure can be given for any period. */
$fact = static function (string $ask, string $words, callable $answer, bool $when = false) use (&$topics, &$facts): void { $topics[] = ['ask' => $ask, 'words' => $words, 'kind' => 'count', 'answer' => $answer, 'when' => $when]; $facts[] = $ask; };
/** Number and total of posted entries in a period, without reversed ones. */
$sum = static fn(string $table, string $date, string $where, array $p, array $when): array => one("SELECT COUNT(*) AS n, COALESCE(SUM(amount),0) AS v FROM $table WHERE tenant_id = ? AND $date BETWEEN ? AND ? AND status = 'posted' AND reversal_of_id IS NULL AND $where", [$t, $when[0], $when[1], ...$p]);
$know = static function (string $ask, string $words, string $text, array $links = [], string $kind = 'why') use (&$topics): void { $topics[] = ['ask' => $ask, 'words' => $words, 'kind' => $kind, 'answer' => ['text' => places($text), 'links' => $links]]; };
$go = static fn(string $label, string $page, bool $may): array => $may ? [[$label, $page]] : [];

// ------------------------------------------------------------ Figures, each behind its own permission
if (can('approvals.view')) {
    $fact('What is waiting for approval?', 'request decide decision pending approvals many', static function () use ($t, $me, $perms, $within, $many): array {
        [$w, $p] = $within($perms['approvals.view'], 'r.branch_id', 'r.requested_by'); $open = "r.tenant_id = ? AND r.status = 'pending' AND (r.expires_at IS NULL OR r.expires_at > UTC_TIMESTAMP())";
        $r = one("SELECT COUNT(*) AS n, COALESCE(SUM(r.requested_by = ?),0) AS mine FROM approval_requests r WHERE $open AND $w", [$me['id'], $t, ...$p]); $n = (int) $r['n']; $mine = (int) $r['mine']; if ($n === 0) { return ['text' => 'Nothing is waiting for approval.', 'links' => [['Open Approvals', 'approvals.php']]]; }
        return ['text' => $many($n, 'request is', 'requests are') . ' waiting.' . ($mine > 0 ? ' ' . $many($mine, 'of them is yours, so another person', 'of them are yours, so other people') . ' must decide.' : ''), 'list' => q("SELECT r.summary FROM approval_requests r WHERE $open AND $w ORDER BY r.requested_by = ?, r.id LIMIT 4", [$t, ...$p, $me['id']])->fetchAll(PDO::FETCH_COLUMN), 'links' => [['Open Approvals', 'approvals.php']]];
    });
}
$fact('What happened to my own requests?', 'request asked approved sent waiting still status', static function () use ($t, $me, $yes, $gf): array {
    $r = q("SELECT request_number, summary, status, expires_at IS NOT NULL AND expires_at <= UTC_TIMESTAMP() AS gone FROM approval_requests WHERE tenant_id = ? AND requested_by = ? ORDER BY id DESC LIMIT 5", [$t, $me['id']])->fetchAll();
    return $r === [] ? ['text' => 'You have not asked for any approval yet.'] : ['text' => 'Your latest requests:', 'list' => array_map(static fn($x) => $x['summary'] . ': ' . ($x['status'] === 'pending' && $x['gone'] ? 'expired' : str_replace('_', ' ', $x['status'])), $r), 'links' => $yes('savings_transactions.deposit', 'savings_transactions.withdraw', 'savings_transactions.transfer') ? [$gf ? ['Finish approved ones under Deposits', 'take_deposit.php'] : ['Finish approved ones at the Counter', 'counter.php']] : []];
});
if ($has('savings') && can('teller_sessions.open')) {
    $fact('Is my till open, and what should it hold?', 'till cash balance limit count much', static function () use ($t, $me, $cur): array {
        $l = one("SELECT l.id, l.deposit_limit, l.withdrawal_limit, c.name, c.balance FROM tellers l JOIN cash_accounts c ON c.tenant_id = l.tenant_id AND c.id = l.cash_account_id WHERE l.tenant_id = ? AND l.user_id = ? AND l.status = 'active'", [$t, $me['id']]); if ($l === null) { return ['text' => 'You do not have a till. An administrator adds one under Tills and vaults.']; }
        $s = one("SELECT business_date, status FROM teller_sessions WHERE tenant_id = ? AND teller_id = ? AND status IN ('open','pending_close') ORDER BY id DESC LIMIT 1", [$t, $l['id']]);
        return ['text' => $l['name'] . ' is ' . ($s === null ? 'closed.' : ($s['status'] === 'open' ? 'open for ' . show_date($s['business_date']) . '.' : 'counted and waits for a supervisor.')), 'rows' => [['It should hold', money($l['balance'], $cur)], ['Deposits up to', gf_only() ? 'Any amount' : money($l['deposit_limit'], $cur)], [gf_only() ? 'Pays out up to' : 'Withdrawals up to', money($l['withdrawal_limit'], $cur)]], 'links' => [['Open My till', 'till.php']]];
    });
}
if ($has('savings') && isset($perms['savings_transactions.view'])) {
    $fact($gf ? 'How much was paid into the guaranteed fund today?' : 'How much was deposited and withdrawn today?', 'deposit withdrawal transaction cash total counter money gf guaranteed fund', static function (array $when) use ($t, $cur, $perms, $within, $reach): array {
        $s = $perms['savings_transactions.view']; [$w, $p] = $within($s, 'branch_id', 'created_by'); $r = one("SELECT COALESCE(SUM(IF(txn_type = 'deposit', amount, 0)),0) AS paid_in, COALESCE(SUM(txn_type = 'deposit'),0) AS ins, COALESCE(SUM(IF(txn_type = 'withdrawal', amount, 0)),0) AS paid_out, COALESCE(SUM(txn_type = 'withdrawal'),0) AS outs FROM savings_transactions x WHERE tenant_id = ? AND txn_date BETWEEN ? AND ? AND status = 'posted' AND reversal_of_id IS NULL AND $w AND " . (gf_only() ? 'savings_account_id IN (SELECT a.id FROM savings_accounts a WHERE a.tenant_id = x.tenant_id AND ' . gf_filter('a') . ')' : '1 = 1'), [$t, $when[0], $when[1], ...$p]);
        return ['text' => ucfirst(chat_dates($when)) . ', for ' . $reach($s) . ':', 'rows' => [['Deposits (' . $r['ins'] . ')', money($r['paid_in'], $cur)], ['Withdrawals (' . $r['outs'] . ')', money($r['paid_out'], $cur)], ['Difference', money(bcsub((string) $r['paid_in'], (string) $r['paid_out'], 4), $cur)]], 'links' => [['See the transactions', 'savings_transactions.php?from=' . $when[0] . '&to=' . $when[1]]]];
    }, true);
}
if ($has('savings') && ($perms['savings_accounts.view'] ?? 'own') !== 'own') {
    $fact($gf ? 'How much is in the guaranteed fund?' : 'How much do customers have in savings?', 'balance total held account', static function () use ($gf, $t, $cur, $perms, $many, $reach): array { $s = $perms['savings_accounts.view']; [$w, $p] = branch_filter($s, 'branch_id'); $r = one("SELECT COUNT(*) AS n, COALESCE(SUM(ledger_balance),0) AS held FROM savings_accounts a WHERE tenant_id = ? AND status <> 'closed' AND $w AND " . gf_filter('a'), [$t, ...$p]); return ['text' => money($r['held'], $cur) . ' in ' . ($gf ? $many((int) $r['n'], 'guaranteed fund account', 'guaranteed fund accounts') : $many((int) $r['n'], 'savings account', 'savings accounts')) . ', for ' . $reach($s) . '.', 'links' => [[$gf ? 'Guaranteed fund accounts' : 'Savings accounts', 'savings_accounts.php']]]; });
}
if (isset($perms['cash.view'])) {
    $fact('How much cash is in the tills and vaults?', 'cash vault till money total', static function () use ($t, $cur, $perms, $within): array { [$w, $p] = $within($perms['cash.view'], 'branch_id', 'custodian_user_id'); $r = q("SELECT name, balance FROM cash_accounts WHERE tenant_id = ? AND is_active = 1 AND cash_type <> 'collector' AND $w ORDER BY cash_type = 'vault' DESC, name LIMIT 8", [$t, ...$p])->fetchAll(); return $r === [] ? ['text' => 'You have no till or vault to look at.'] : ['text' => 'Cash in the records now:', 'rows' => array_map(static fn($x) => [$x['name'], money($x['balance'], $cur)], $r), 'links' => [can('cash.transfer') || can('cash.approve') || can('reports_cash.view') ? ['Vault', 'vault.php'] : ['Tills and vaults', 'cash.php']]]; });
    if ($yes('cash.transfer', 'cash.approve')) { $fact('Which cash transfers are waiting?', 'cash transfer waiting approve send receive way treasury pending money moving', static function () use ($t, $cur, $perms, $within): array { [$w, $p] = $within($perms['cash.view'], 'branch_id', 'created_by'); $r = q("SELECT status, COUNT(*) AS n, SUM(amount) AS total FROM cash_transfers WHERE tenant_id = ? AND status IN ('pending_approval','approved','dispatched') AND $w GROUP BY status ORDER BY status", [$t, ...$p])->fetchAll(); $say = ['pending_approval' => 'Waiting for approval', 'approved' => 'Approved, not sent yet', 'dispatched' => 'On the way']; return $r === [] ? ['text' => 'No cash transfer is waiting.', 'links' => [['Vault', 'vault.php']]] : ['text' => 'These cash transfers are waiting:', 'rows' => array_map(static fn($x) => [$say[$x['status']] . ' (' . $x['n'] . ')', money($x['total'], $cur)], $r), 'links' => [['Vault', 'vault.php']]]; }); }
}
if ($has('loans') && isset($perms['loans.view'])) {
    $fact('Which customers are late with their loans?', 'late overdue default recovery repayment day list owe', static function () use ($t, $cur, $perms, $many, $reach): array {
        $s = $perms['loans.view']; [$w, $p] = loan_filter($s); $w = "l.tenant_id = ? AND l.status IN ('active','in_arrears') AND l.days_overdue > 0 AND $w"; $r = one("SELECT COUNT(*) AS n, COALESCE(SUM(l.arrears_amount),0) AS late FROM loans l WHERE $w", [$t, ...$p]); if ((int) $r['n'] === 0) { return ['text' => 'No loan is late, for ' . $reach($s) . '.']; }
        return ['text' => $many((int) $r['n'], 'loan is', 'loans are') . ' late with ' . money($r['late'], $cur) . ', for ' . $reach($s) . '. The longest overdue first:', 'cards' => array_map(static fn($x) => ['title' => $x['display_name'], 'sub' => money($x['arrears_amount'], $cur) . ' late, ' . $many((int) $x['days_overdue'], 'day', 'days'), 'to' => 'loan.php?id=' . $x['id'], 'photo' => photo_url($x['customer_id'])], q("SELECT l.id, l.customer_id, c.display_name, l.days_overdue, l.arrears_amount FROM loans l JOIN customers c ON c.tenant_id = l.tenant_id AND c.id = l.customer_id WHERE $w ORDER BY l.days_overdue DESC, l.id LIMIT 5", [$t, ...$p])->fetchAll()), 'links' => [['Late customers by officer', 'credit_officers.php']]];
    });
    $fact('How much is lent out, and what is our PAR?', 'loan par risk portfolio active principal total number', static function () use ($t, $cur, $perms, $reach): array {
        $s = $perms['loans.view']; [$w, $p] = loan_filter($s); $r = one("SELECT COUNT(*) AS n, COALESCE(SUM(l.principal_outstanding),0) AS owed, COALESCE(SUM(IF(l.days_overdue >= 1, l.principal_outstanding, 0)),0) AS r1, COALESCE(SUM(IF(l.days_overdue >= 30, l.principal_outstanding, 0)),0) AS r30 FROM loans l WHERE l.tenant_id = ? AND l.status IN ('active','in_arrears') AND $w", [$t, ...$p]);
        $share = static fn($x): string => bccomp((string) $r['owed'], '0', 4) > 0 ? number_format((float) bcdiv(bcmul((string) $x, '100', 6), (string) $r['owed'], 6), 1) . '%' : '0%';
        return ['text' => 'For ' . $reach($s) . ':', 'rows' => [['Running loans', number_format((int) $r['n'])], ['Principal owed', money($r['owed'], $cur)], ['In loans 1 day late or more', $share($r['r1'])], ['In loans 30 days late or more', $share($r['r30'])]], 'links' => [['Officers and PAR', 'credit_officers.php'], ['Loan report', 'loan_report.php']]];
    });
}
if ($has('loans') && isset($perms['loans.view'])) {
    $fact('How much was repaid on loans today?', 'loan repayment paid back came collected received total', static function (array $when) use ($t, $cur, $perms, $reach): array {
        $s = $perms['loans.view']; [$w, $p] = loan_filter($s); $r = one("SELECT COUNT(*) AS n, COALESCE(SUM(x.amount),0) AS v, COALESCE(SUM(x.principal_amount),0) AS pri, COALESCE(SUM(x.interest_amount),0) AS inte, COALESCE(SUM(x.fees_amount + x.penalty_amount),0) AS fee FROM loan_repayments x JOIN loans l ON l.tenant_id = x.tenant_id AND l.id = x.loan_id WHERE x.tenant_id = ? AND x.txn_date BETWEEN ? AND ? AND x.status = 'posted' AND x.reversal_of_id IS NULL AND $w", [$t, $when[0], $when[1], ...$p]);
        return ['text' => ucfirst(chat_dates($when)) . ', for ' . $reach($s) . ':', 'rows' => [['Repayments (' . $r['n'] . ')', money($r['v'], $cur)], ['Of this, principal', money($r['pri'], $cur)], ['Interest', money($r['inte'], $cur)], ['Fees and penalties', money($r['fee'], $cur)]], 'links' => [['Loan report', 'loan_report.php']]];
    }, true);
    $fact('How much was paid out in loans today?', 'loan payout given new lent lend disbursed total', static function (array $when) use ($t, $cur, $perms, $many, $reach): array { $s = $perms['loans.view']; [$w, $p] = loan_filter($s); $r = one("SELECT COUNT(*) AS n, COALESCE(SUM(l.principal_amount),0) AS v FROM loans l WHERE l.tenant_id = ? AND l.disbursed_on BETWEEN ? AND ? AND l.status <> 'cancelled' AND $w", [$t, $when[0], $when[1], ...$p]); return ['text' => money($r['v'], $cur) . ' in ' . $many((int) $r['n'], 'loan', 'loans') . ' paid out ' . chat_dates($when) . ', for ' . $reach($s) . '.', 'links' => [['Loans', 'loans.php']]]; }, true);
}
if ($has('expenses') && isset($perms['expenses.view'])) {
    $fact('How much did we spend on expenses today?', 'expense cost paid total rent salary bill', static function (array $when) use ($t, $cur, $perms, $within, $sum, $many, $reach): array {
        $s = $perms['expenses.view']; [$w, $p] = $within($s, 'branch_id', 'created_by'); $r = $sum('expenses', 'txn_date', $w, $p, $when); [$w, $p] = $within($s, 'x.branch_id', 'x.created_by');
        return ['text' => money($r['v'], $cur) . ' in ' . $many((int) $r['n'], 'expense', 'expenses') . ' ' . chat_dates($when) . ', for ' . $reach($s) . '.' . ((int) $r['n'] > 0 ? ' Most went to:' : ''), 'rows' => array_map(static fn($x) => [$x['name'], money($x['v'], $cur)], q("SELECT c.name, SUM(x.amount) AS v FROM expenses x JOIN expense_categories c ON c.tenant_id = x.tenant_id AND c.id = x.expense_category_id WHERE x.tenant_id = ? AND x.txn_date BETWEEN ? AND ? AND x.status = 'posted' AND x.reversal_of_id IS NULL AND $w GROUP BY c.id, c.name ORDER BY v DESC, c.name LIMIT 4", [$t, $when[0], $when[1], ...$p])->fetchAll()), 'links' => [['Expenses', 'expenses.php']]];
    }, true);
}
if ($has('loans') && isset($perms['loan_applications.view'])) {
    $fact('Which loan applications are open?', 'loan application waiting review pending submitted many', static function () use ($t, $cur, $perms, $many): array { [$w, $p] = application_filter($perms['loan_applications.view']); $w = "a.tenant_id = ? AND a.status IN ('submitted','in_review') AND $w"; $n = (int) q("SELECT COUNT(*) FROM loan_applications a WHERE $w", [$t, ...$p])->fetchColumn(); return $n === 0 ? ['text' => 'No application is waiting for a decision.', 'links' => [['Applications', 'loan_applications.php']]] : ['text' => $many($n, 'application waits', 'applications wait') . ' for a decision:', 'cards' => array_map(static fn($x) => ['title' => $x['display_name'], 'sub' => money($x['requested_amount'], $cur), 'to' => 'loan_application.php?id=' . $x['id'], 'photo' => photo_url($x['customer_id'])], q("SELECT a.id, a.customer_id, c.display_name, a.requested_amount FROM loan_applications a JOIN customers c ON c.tenant_id = a.tenant_id AND c.id = a.customer_id WHERE $w ORDER BY a.id LIMIT 5", [$t, ...$p])->fetchAll()), 'links' => [['Applications', 'loan_applications.php']]]; });
}
if ($has('susu') && isset($perms['susu_collections.view'])) {
    $fact('How much susu was collected today?', 'susu contribution collect total field', static function (array $when) use ($cur, $perms, $within, $sum, $many, $reach): array { $s = $perms['susu_collections.view']; $r = $sum('susu_collections', 'txn_date', ...[...$within($s, 'branch_id', 'collector_user_id'), $when]); return ['text' => money($r['v'], $cur) . ' in ' . $many((int) $r['n'], 'collection', 'collections') . ' ' . chat_dates($when) . ', for ' . $reach($s) . '.', 'links' => [['Field monitor', 'field_monitor.php']]]; }, true);
}
if ($has('susu') && can('susu_collections.create')) {
    $fact('How much susu cash do I hold?', 'susu cash hand over collector remittance', static function () use ($t, $me, $cur, $go): array { $v = q("SELECT SUM(balance) FROM cash_accounts WHERE tenant_id = ? AND custodian_user_id = ? AND cash_type = 'collector'", [$t, $me['id']])->fetchColumn(); return $v === null ? ['text' => 'No collection cash is recorded in your name.'] : ['text' => 'The records show that you hold ' . money($v, $cur) . '. Hand it in to a teller of your branch.', 'links' => $go('Collector cash', 'remittances.php', can('remittances.view'))]; });
}
if (isset($perms['customers.view'])) {
    $fact('How many customers do we have?', 'customer active total number joined', static function () use ($t, $today, $perms, $reach): array { $s = $perms['customers.view']; [$w, $p] = customer_filter($s); $r = one("SELECT COALESCE(SUM(c.status = 'active'),0) AS n, COALESCE(SUM(c.status = 'pending'),0) AS w, COALESCE(SUM(c.status = 'active' AND c.joined_on >= ?),0) AS fresh FROM customers c WHERE c.tenant_id = ? AND $w", [(new DateTimeImmutable($today))->modify('-29 days')->format('Y-m-d'), $t, ...$p]); return ['text' => 'For ' . $reach($s) . ':', 'rows' => [['Active customers', number_format((int) $r['n'])], ['Joined in 30 days', number_format((int) $r['fresh'])], ['Pending', number_format((int) $r['w'])]], 'links' => [['Customers', 'customers.php']]]; });
}
if (isset($perms['customers.view'])) {
    $fact('How many customers joined today?', 'customer new joined registered added opened', static function (array $when) use ($t, $perms, $many, $reach): array { $s = $perms['customers.view']; [$w, $p] = customer_filter($s); $w = "c.tenant_id = ? AND c.joined_on BETWEEN ? AND ? AND $w"; $n = (int) q("SELECT COUNT(*) FROM customers c WHERE $w", [$t, $when[0], $when[1], ...$p])->fetchColumn(); return ['text' => ($n === 0 ? 'No customer' : $many($n, 'customer', 'customers')) . ' joined ' . chat_dates($when) . ', for ' . $reach($s) . '.', 'cards' => array_map(static fn($x) => ['title' => $x['display_name'], 'sub' => $x['customer_number'], 'to' => customer_url($x['id']), 'photo' => photo_url($x['id'])], q("SELECT c.id, c.display_name, c.customer_number FROM customers c WHERE $w ORDER BY c.id DESC LIMIT 4", [$t, $when[0], $when[1], ...$p])->fetchAll())]; }, true);
}
$fact('What is the business date?', 'businessday today open current', static fn(): array => ['text' => 'The business date is ' . show_date($today) . '. Every receipt carries this date. It moves forward only when someone closes the day.', 'links' => $go('Day close', 'day_close.php', can('periods.view'))]);
$fact('Do I have new notices?', 'notice unread message', static function () use ($t, $me, $many): array { $r = q('SELECT title FROM notifications WHERE tenant_id = ? AND user_id = ? AND read_at IS NULL ORDER BY id DESC LIMIT 4', [$t, $me['id']])->fetchAll(PDO::FETCH_COLUMN); $n = (int) q('SELECT COUNT(*) FROM notifications WHERE tenant_id = ? AND user_id = ? AND read_at IS NULL', [$t, $me['id']])->fetchColumn(); return ['text' => $n === 0 ? 'You have no new notices.' : 'You have ' . $many($n, 'new notice:', 'new notices:'), 'list' => $r, 'links' => [['Open notices', 'notifications.php']]]; });
if (can('settings.view')) {
    $fact('What does our KUDIX plan include?', 'plan subscription module renew expire price pay', static function () use ($t, $me): array { $s = one("SELECT p.name, s.status, s.current_period_end FROM subscriptions s JOIN subscription_plans p ON p.id = s.plan_id WHERE s.tenant_id = ? AND s.status <> 'superseded' ORDER BY s.id DESC LIMIT 1", [$t]); if ($s === null) { return ['text' => 'No subscription is recorded yet.', 'links' => [['Subscription', 'subscription.php']]]; } return ['text' => 'Your plan is ' . $s['name'] . '. The present period ends on ' . show_date($s['current_period_end']) . '. It includes: ' . strtolower(str_replace('_', ' ', implode(', ', $me['modules']))) . '.', 'links' => [['Subscription', 'subscription.php']]]; });
}

// ------------------------------------------------------------ Tasks: the same list as Find a task, answered for this person
/** Explanations in the words of this institution. What only fits an institution with a guaranteed fund and three roles is left out elsewhere. */
$fit = static fn(array $list): array => array_values(array_map('places', $gf ? $list : array_filter($list, static fn($x) => preg_match('~guaranteed fund|accountant|general manager|cashier|call over|two accounts|starts with 1~i', $x) !== 1)));
$ways = task_list(); if ($gf) { $ways = array_filter(array_map(static fn($list) => array_values(array_filter($list, static fn($x) => who_can((string) ((array) $x[3])[count((array) $x[3]) - 1]) !== '')), $ways)); } $turn = static fn(string $what): string => 'How do I ' . (str_starts_with($what, 'KYC') ? $what : lcfirst($what)) . '?'; $done = [];
$task = static function (array $x) use ($has, $fit): callable {
    return static function (string $asked = '') use ($x, $has, $fit): array {
        [$what, $page, $how, $perm] = $x; $perm = (array) $perm; $in = !isset($x[4]) || $has($x[4]); $may = $in && array_filter($perm, 'can') === $perm; $who = who_can((string) end($perm)); $ask = preg_match('~\bwho\b~i', $asked) === 1;
        if (!$in) { return ['text' => $what . ': your KUDIX plan does not include this. ' . (can('settings.view') ? 'You can look at your plan and ask KUDIX to change it.' : 'Your administrator can ask KUDIX to add it.'), 'links' => can('settings.view') ? [['See your plan', 'subscription.php']] : []]; }
        if (!$may) { return ['text' => ($ask ? '' : 'Your role cannot do this. ') . ($who !== '' ? ($ask ? 'This is done by: ' : 'Ask someone with the role ') . $who . '.' : 'Nobody has this right yet. An administrator gives it under Roles.') . ' They go to: ' . $how . '.']; }
        return ['text' => ($ask && $who !== '' ? 'You can, like everyone with the role ' . $who . '. ' : '') . 'Go to: ' . $how . '.', 'steps' => $fit(ASSIST_STEPS[$what] ?? []), 'links' => [[$what, $page]], 'tour' => preg_match('~^(customer_add|loan_apply|loan_repay|take_deposit|savings_open|counter|susu_open|susu_payout|collect|deposit_open|journal_new|expense|staff_member|till|remittances)\.php~', $page) === 1];
    };
};
$also = ['Cancel a wrong deposit or withdrawal' => 'delete transaction receipt amount', 'Record an expense' => 'rent bill fuel electricity pay paid spend', 'Pay staff salaries' => 'salary salaries wages payroll payslip ssnit paye staff worker pay', 'See profit, assets and what is left to do' => 'month income loss', 'Take a deposit or pay a withdrawal' => 'record bring brought give cash serve customer receive', 'Close the business day' => 'businessday end night', 'See who changed what' => 'audit who history log record', 'Take a loan repayment' => 'customer pay payment record receive', 'Change what a role may do' => 'create new add role', 'Start a new loan application' => 'give ask apply', 'Add a photo or ID document' => 'picture ghana card', 'Print or download a report' => 'excel export', 'Add a staff member' => 'teller cashier officer manager user account invite', 'See the balance sheet or income statement' => 'profit loss trial', 'Change limits and approval rules' => 'teller limit logo colour name setting'];
$does = ['Take a deposit or pay a withdrawal' => ['deposit', 'withdrawal', 'transfer'], 'Take a loan repayment' => ['repayment', 'payment'], 'Add a photo or ID document' => ['photo'], 'Choose which SMS go out' => ['sms'], 'Record an expense' => ['expense'], 'Print a savings statement' => ['statement'], 'See profit, assets and what is left to do' => ['profit'], 'Change what a role may do' => ['role'], 'Start a new loan application' => ['apply'], 'Print or download a report' => ['report']];
foreach ($ways as $g => $list) { foreach ($list as $x) { $topics[] = ['does' => $does[$x[0]] ?? [], 'plus' => ['Approve or refuse a loan application' => .08, 'Start a new loan application' => .1, 'Change what a role may do' => .12][$x[0]] ?? 0, 'ask' => $turn($x[0]), 'words' => $g . ' ' . $x[2] . ' ' . ($also[$x[0]] ?? ''), 'kind' => 'how', 'answer' => $task($x), 'say' => 'Go to: ' . $x[2] . '. ' . implode(' ', $fit(ASSIST_STEPS[$x[0]] ?? [])) . (isset($x[4]) && !$has($x[4]) ? ' (Not part of the plan of this institution.)' : (array_filter((array) $x[3], 'can') === (array) $x[3] ? '' : ' (Their role does not allow it. A colleague with another role does this.)'))]; if ((!isset($x[4]) || $has($x[4])) && array_filter((array) $x[3], 'can') === (array) $x[3]) { $done[] = [$x[1], $turn($x[0]), $g]; } } }

// ------------------------------------------------------------ Explanations. They hold for every institution.
if ($gf && $has('loans')) {
    $know('What is the guaranteed fund?', 'gf guarantee guaranteed fund collateral guaranteed account security', 'The guaranteed fund is money the customer pays in before a loan, as security. It must reach a percentage of the loan, or the application cannot be sent for approval. It is held until the loan is repaid. If the customer cannot pay, it pays the loan, after the General Manager approves.', [...$go('Take a guaranteed fund deposit', 'take_deposit.php', can('savings_transactions.deposit')), ...$go('Guaranteed fund accounts', 'savings_accounts.php', can('savings_accounts.view'))]);
    $know('How many loans can a customer have at once?', 'many loans two second third another limit most maximum same time more than one refinance refinancing top topup increase bigger larger', 'One at a time. A new loan cannot be processed while an earlier one is still being repaid or an application is waiting. When the loan is fully repaid, the next one can start.', $go('Loans', 'loans.php', can('loans.view')), 'count');
    $fact('How much must be in the guaranteed fund for a loan?', 'gf guarantee guaranteed fund percent percentage share loan needed required minimum', static function () use ($t, $go): array { $r = q('SELECT name, gf_percent FROM loan_products WHERE tenant_id = ? AND is_active = 1 ORDER BY name LIMIT 10', [$t])->fetchAll(); return ['text' => 'The guaranteed fund is this share of the amount asked for. The General Manager sets it for each loan product:', 'rows' => array_map(static fn($x) => [$x['name'], $x['gf_percent'] === null ? 'Not set yet' : (float) $x['gf_percent'] . '%'], $r), 'links' => $go('Loan products', 'loan_products.php', can('loan_products.view'))]; });
    $know('Why can I not send a loan application?', 'loan application submit send refused gf guarantor missing small approval blocked', 'Check two things. The free guaranteed fund must be at least the percentage of this loan, or the application is refused: Reconcile shows it in red or green, and you can try an amount there. Take a guaranteed fund deposit first. And the customer needs a guarantor with a picture and an ID: add them on the customer\'s page.', $go('Loan applications', 'loan_applications.php', isset($perms['loan_applications.view'])));
    $know('Who approves a loan?', 'loan approve approval general manager decide who application step', 'The General Manager or the accountant. One of them is enough, and waiting loans are listed under Approvals. Nobody approves an application they made. After that the accountant or the General Manager pays it out, but not the one who approved it.', $go('Loan applications', 'loan_applications.php', isset($perms['loan_applications.view'])));
    $know('How do I use the guaranteed fund when a customer cannot pay?', 'gf guarantee guaranteed fund defray pay loan cannot unable default late use', ($gf ? 'Open ' . (menu_grouped() ? 'Loans' : 'More') . ', then Pay off from guaranteed fund, find the loan, enter the amount' : 'Open Take repayment, find the loan, choose "From the guaranteed fund"') . ' and write why. ' . ($gf ? 'The General Manager approves it. Then the' : 'A second person approves it. Then the') . ' guaranteed fund goes down and the loan repayment still to be paid goes down by the same amount.' . ($gf ? ' It is not in the Call over, because no cash moves. You find it under Reconcile of the customer. A wrong one is reversed on the same day: open its receipt from there.' : ''), $go($gf ? 'Pay off from guaranteed fund' : 'Take repayment', 'loan_repay.php', can('loans.repay') || ($gf && can('loans.approve'))), 'how');
    $know('How does a customer get their guaranteed fund back?', 'gf guarantee guaranteed fund withdraw refund return back release', 'When the loan is fully repaid, the guaranteed fund is free again. Only the General Manager pays it back: Customers, then Guaranteed fund withdrawal. Find the account, enter the amount and choose the vault. A customer with a loan to pay cannot take it out.', $go('Guaranteed fund withdrawal', 'counter.php', can('savings_transactions.withdraw')), 'how');
    $know('Has this customer repaid well before?', 'credit history past previous old loans performance behaviour record repaid good bad payer trust late on time', 'Open the customer, then Credit history. It lists every loan the customer received, running and finished: what was borrowed, repaid and is still owed, how many instalments were paid on time, the longest delay, penalties, and whether the guaranteed fund had to pay. Open Instalments under a loan to see each date.', $go('Customers', 'customers.php', can('customers.view')));
    $know('Can I open a savings or susu account?', 'open savings susu fixed deposit account new create record collection', 'Your institution works with two accounts for each customer: the loan repayment account and the guaranteed fund. KUDIX opens both when you register the customer, so there is nothing else to open.', $go('Add a customer', 'customer_add.php', can('customers.create')));
    $know('How does a group loan work?', 'group loan groups members member team solidarity women traders apply different amounts', 'Create the group under Groups and add its members. Each member who borrows gets a loan of their own, with an own amount, and pays the guaranteed fund and the repayments into their own accounts. Before the group applies, take the processing and application fee into the group\'s loan repayment account, and the guaranteed fund of each member into the member\'s account. A group gets no new loan while any member still owes.', $go('Groups', 'groups.php', isset($perms['customers.view'])));
    $know('When is the processing and application fee paid?', 'processing application fee charge pay before loan principal deduct deducted taken', 'Before the loan is applied for. Take it on Deposit, in the fee box, into the loan repayment account of the customer or the group. It is not taken from the loan: the customer receives the full amount. Without it the application is refused. One fee is good for one application.', $go('Deposit', 'take_deposit.php', $yes('loans.repay')));
    $know('How do I move money that went into the wrong account?', 'transfer wrong account entry mistake move correct officer closed day yesterday', 'On the same day, the entry is reversed on Call over. After the day is closed only the General Manager can move it: open Transfer a wrong entry, find the receipt, enter the right account number and the reason. Both accounts are corrected on today\'s date and the old loan repayment or fee is not shown any more. A guaranteed fund deposit stays, with the transfer out of the account beside it. The page lists the transfers of this week and starts empty every week. All of them stay under Reconcile of both customers.', $go('Transfer a wrong entry', 'transfer.php', isset($perms['fund_transfers.create'])));
    $know('What do the account numbers mean?', 'account number loan repayment gf 1000 2000 digits', 'Every customer has two accounts with the same last digits. The loan repayment account starts with 1, for example 100000001000. The guaranteed fund account starts with 2, for example 200000001000. Any of them finds the customer.', $go('Reconcile', 'balance.php', isset($perms['customers.view'])));
    $know('How do areas and officers work?', 'area officer credit officer responsible zone place drop', 'Every area has one officer. When you choose the area of a new customer, its officer is chosen for you. That officer looks after the customers of the area, but any officer can receive their cash. The General Manager adds areas, can make the account of a new officer in the same step and can hand an area to another officer.', $go('Areas', 'areas.php', $yes('areas.view', 'areas.manage', 'areas.edit')));
    $know('What if a customer\'s balance is not the same as in the system?', 'customer balance card passbook not equal different difference reconcile reconciliation system wrong', 'Open ' . (menu_grouped() ? 'Customers, then Reconcile,' : 'Reconcile') . ' and find the customer. Choose two dates: every guaranteed fund deposit and loan repayment between them is listed with its date and amount. Go through the list with the receipts of the customer. A receipt that is not in the list was never entered: enter it under Deposit. An entry that does not belong there is reversed.', $go('Reconcile', 'balance.php', can('customers.view') && can('loans.view') && can('deposit_checks.view')), 'how');
    $know('Can a customer pay by bank?', 'bank slip transfer pay payment repayment deposit cash only method', 'No. Loan repayments and guaranteed fund deposits are received in cash only, by any officer. Enter them under Deposit.', $go('Deposit', 'take_deposit.php', $yes('loans.repay', 'savings_transactions.deposit')));
    $know('How can I work with two accounts at the same time?', 'two accounts open same browser mixed another login switch second user', 'Open your name at the top right and choose Open another account. It opens in its own window and both stay signed in, each for itself.', []);
    $know('How do I reconcile deposits?', 'reconcile reconciliation deposit gf repayment check match receipt officer', 'Open Cash, then Deposit reconciliation. You see every guaranteed fund deposit and loan repayment of all areas. Compare each with its receipt and the cash, tick it and mark it as checked, or report a problem.', $go('Deposit reconciliation', 'deposit_reconcile.php', $yes('deposit_checks.view', 'deposit_checks.create')), 'how');
}
$know('Why must someone else approve my entry?', 'approval own maker checker second person cannot myself self', 'It protects you and the money: one person enters, another decides. Nobody can approve their own request, unless your institution allows it up to an amount under Settings.', $go('Open Approvals', 'approvals.php', can('approvals.view')));
$know('Why is my deposit or withdrawal still waiting?', 'waiting status change approval limit teller counter amount above', $gf ? 'Loan repayments and guaranteed fund deposits never wait: they are posted as soon as you save them. Only guaranteed fund paid back to a customer and a loan paid off from the guaranteed fund wait, until the General Manager approves them. A withdrawal is then finished at Guaranteed fund withdrawal, in the box Your requests.' : 'The amount is above your limit, so a manager must approve it. Then you finish it yourself at the Counter, in the box Your requests. Do not take or pay cash before that.', $go($gf ? 'Open Deposit' : 'Open the Counter', $gf ? 'take_deposit.php' : 'counter.php', $has('savings') && $yes('savings_transactions.deposit', 'savings_transactions.withdraw')));
$know('What do I do after a mistake?', 'reversal wrong amount receipt entry delete remove transaction posted', 'Nothing is deleted. Someone with the right opens the receipt and asks for a reversal, and another person approves it. A reversed entry is not shown any more. The audit log keeps it. ' . ($gf ? 'For a guaranteed fund deposit' : 'For savings') . ', ask the role ' . (who_can('savings_transactions.reverse') ?: 'that your administrator chooses') . '.', $go('Find the receipt', 'savings_transactions.php', $has('savings') && can('savings_transactions.view')));
if (can('deposit_checks.view')) {
    $over = $gf ? 'Open Call over' : 'Open Cash, then Call over report'; $know('What is the call over report?', 'call over report officer total entered bank sent match deposits end day compare empty disappeared yesterday', 'It shows the guaranteed fund deposits and loan repayments of the current business day in one table: the time, the customer, the account that was paid into, the officer and the amount. Above it stand the totals of every officer and whether the accountant has received the cash. Choose an officer to see only their entries. After every day close the page starts empty again. Older entries stay under Reconcile and in the reports.', $go('Call over report', 'call_over.php', true));
    if ($yes('teller_sessions.open', 'cash.transfer', 'cash.approve')) { $know('What do I do with the cash I collected?', 'cash collections receipts hand in give accountant confirm equal figures money end day', 'Enter every receipt under ' . ($gf ? 'Deposit' : 'Guaranteed fund and loan deposits') . '. At the end of the day give the cash to the accountant. They count it, open the call over and press Confirm cash. If some is really missing, the General Manager can accept the shortage with a written reason. The cash is then in the vault' . ($gf ? '. You do not close your till yourself: it closes with the day.' : ' and you can close your till.'), $go('Call over report', 'call_over.php', true), 'how'); $know('What must the accountant check before closing the day?', 'accountant figures every officer confirm close business day equal cash entered', ($gf ? 'Open Closing, then Day close' : 'Open Cash, then Day close') . '. The table shows for every officer the guaranteed fund and loan repayments they entered. Count the cash of each officer and press Confirm cash when it is equal. The day closes only when all are confirmed' . ($gf ? '. Empty tills close with it; a till that still holds cash is counted first.' : ' and all tills are closed.'), $go('Day close', 'day_close.php', can('periods.view'))); $know('What is a till and what is a vault?', 'till vault drawer safe difference meaning', 'A till is the cash drawer of one officer. ' . ($gf ? 'The General Manager or the accountant opens it in the morning, and it closes with the business day.' : 'The officer opens it in the morning and closes it after counting.') . ' The vault is the safe of the branch: it is not opened or closed in KUDIX, it only holds cash that is not in a till or at the bank. The accountant sends cash from it and receives cash into it.', $go($gf ? 'Tills' : 'Tills and vaults', 'cash.php', $yes('cash.view', 'tellers.view'))); }
    if ($gf) { $know('Who opens the tills?', 'open opening till tills officer morning who start day closed not open', 'Only the General Manager or the accountant. On the dashboard or under Cash, then Tills, they press Open till beside the officer, or Open all tills. A till starts with the cash that was left in it, and the officer is told that it is open. Tills open when the business date has been reached.', [...$go('Open the tills', 'cash.php', can('teller_sessions.approve')), ...$go('My till', 'till.php', can('teller_sessions.open') && !can('teller_sessions.approve'))], 'how'); }
    if ($yes('savings_transactions.reverse', 'loans.reverse') && can('teller_sessions.approve')) { $know('How do I reverse the wrong entry of an officer?', 'reverse reversal wrong entry mistake officer today cancel deposit repayment', $over . ' and find the entry in the table, or choose the officer first. Beside the entry choose Reverse and say what was wrong. This works for entries of today while the till of the officer is open, and the officer is told. An earlier day needs approval, from the receipt.', $go('Call over report', 'call_over.php', true), 'how'); }
    if ($yes('savings_transactions.reverse', 'loans.reverse') && can('teller_sessions.open')) { $know('How do I reverse my own wrong entry?', 'reverse reversal wrong entry mistake officer today cancel deposit repayment without approval', $over . ' and choose your name. Beside the entry choose Reverse and say what was wrong. No approval is needed for your own entries of today, while your till is open. An earlier day needs approval, from the receipt.', $go('Call over report', 'call_over.php', true), 'how'); }
}
$know('Can I delete a customer?', 'customer reversal delete remove close status leave', 'No record is ever deleted, so that the history stays complete. Open the customer and change the status instead. Someone with accounts or loans still open must first settle those.', $go('Customers', 'customers.php', can('customers.view')));
$know('What does PAR mean?', 'par portfolio risk loan late', 'PAR is portfolio at risk: the part of the money lent that sits in loans with a late payment. PAR 30 counts loans that are 30 days late or more. Lower is better.', $go('Officers and PAR', 'credit_officers.php', $has('loans') && can('loans.view')));
$know('What is KYC, and why is it needed?', 'kyc know customer identity document complete incomplete approve account', 'KYC means knowing your customer: address, next of kin, an ID document and consent to keep their data. Open the customer, then KYC: add the document, and press Approve KYC on the same page. Your settings may require it before an account is opened.', $go('Customers', 'customers.php', can('customers.view')));
if (!$gf) $know('What do dormant, frozen and hold mean?', 'dormant frozen freeze hold account status reactivate', 'Dormant: the account was not used for long. It accepts deposits, but a manager must reactivate it before money goes out. Frozen: nothing goes in or out. Hold: part of the balance cannot be withdrawn.', $go('Savings accounts', 'savings_accounts.php', $has('savings') && can('savings_accounts.view')));
if ($gf) { $know('What if cash is short at the end of the day?', 'cash short shortage missing lost incomplete officer accept reason general manager day close cannot not enough money difference', 'Count again and check the call over for a wrong entry first. If cash is really missing, the General Manager opens Call over or Day close, presses Cash is short beside the officer, enters what was counted and writes the reason. The counted cash goes into the vault, the missing part waits under Shortages and overages until it is decided who bears it, and the day can close. The accountant cannot accept a shortage.', $go('Call over', 'call_over.php', $yes('deposit_checks.view')), 'how'); }
    $know('What if my till does not match?', 'till difference shortage overage short missing extra count supervisor', 'Count again. If it still differs, enter what you counted. A supervisor reviews it: they send it back for a recount, or accept the difference with an explanation. The accountant follows up from there.', $go('Open My till', 'till.php', $has('savings') && can('teller_sessions.open')));
$know('Why can I not see a page or menu?', 'menu missing hidden hiddenpage access page denied permission disappear', 'Either your role does not include it, or your KUDIX plan does not. Find a task shows which one, and who can do the work.', [['Find a task', 'guide.php']]);
$know('How do I change my password?', 'password my own new security', 'Open My security, under your name at the top right. You can also turn on two-factor sign-in there.', [['My security', 'security.php']], 'how');
$know('How do I turn on two-factor sign-in?', 'twofactor phone code security protect signin', 'Open My security, under your name at the top right, and follow the steps with an authenticator app on your phone. If you lose the phone, an administrator can turn it off after checking who you are.', [['My security', 'security.php']], 'how');
$know('Why was I signed out?', 'signout signin session time idle', 'KUDIX signs you out after some time without activity, to protect customers. An open page alone does not count as activity. Your administrator sets the time under Settings.');
$know('When do customers get an SMS?', 'sms message automatic transaction sent customers which', 'Only on their birthday, from 8 in the morning. It goes to customers who agreed to SMS and whose date of birth is recorded. Nothing is sent for deposits, repayments or loans.', [...$go('SMS', 'sms_settings.php', can('integrations.view')), ...$go('Messages', 'messages.php', can('messages.view'))]);
$know('How do birthday SMS work?', 'birthday wish date birth sms greeting', 'KUDIX sends a wish on the birthday, after 8 in the morning. It goes to customers who agreed to SMS and to staff with a phone number, if their date of birth is recorded.', [...$go('SMS', 'sms_settings.php', can('integrations.view')), ...$go('Messages', 'messages.php', can('messages.view'))]);
$know('Why did a customer not get an SMS?', 'sms message receive sent customer arrive', 'Customers get an SMS only on their birthday. Check that the customer agreed to SMS (on their page, under KYC), that the date of birth and phone number are recorded, and that the birthday wishes are switched on under Settings, then SMS. The log under Messages shows the reason.', [...$go('SMS', 'sms_settings.php', can('integrations.view')), ...$go('Messages', 'messages.php', can('messages.view'))]);
$know('Can customers sign in online?', 'online portal customer access internet phone startcode balance', 'No. Only staff use KUDIX. A customer who wants to know a balance visits or calls you, and you look it up under Balance check.', $go('Balance check', 'balance.php', can('customers.view') && can('loans.view')));
$know('How does a customer pay off a loan early?', 'loan early settle repayment finish full payoff', ($gf ? 'Open Deposit, find the customer and use "Pay off the whole loan today"' : 'Open Take repayment, find the loan and use "Pay off the loan today"') . '. An ordinary repayment would not settle it early.', $go($gf ? 'Deposit' : 'Take repayment', $gf ? 'take_deposit.php' : 'loan_repay.php', $has('loans') && can('loans.repay')), 'how');
$know('What should I do with a loan that is late?', 'late follow up visit call promise recovery charge restructure writeoff', 'Call or visit the customer and record it on the loan under Follow-up, with any promise. A charge, a new schedule or a write-off always needs the approval of another person.' . ($gf ? ' If the customer cannot pay, the guaranteed fund can pay the loan: open ' . (menu_grouped() ? 'Loans' : 'More') . ', then Pay off from guaranteed fund. The General Manager approves it.' : '') . '', $go('Late customers', 'credit_officers.php', $has('loans') && can('loans.view')), 'how');
$know('What if a mobile money payment is stuck?', 'mobilemoney payment provider waiting failed pending checking', 'If the page says Waiting for the provider, wait: KUDIX keeps asking. Give no receipt until it says Paid, and never send the same amount again another way. If it says Needs checking, open it to see what is possible.', $go('Payments', 'payments.php', $has('payments') && can('payments.view')));
$know('What happens when the day is closed?', 'close businessday interest till end night', ($gf ? 'The cash of every officer must be confirmed first. Empty tills close with the day. KUDIX' : 'All tills must be closed first. KUDIX') . ' then works out interest, updates late loans and missed contributions, takes monthly fees when due, and compares all records with the ledger. A closed date cannot be opened again.', $go('Day close', 'day_close.php', can('periods.view')));
if (can('periods.view')) { $know('Where are the records of the days that were closed?', 'closed days earlier old past records history entries day archive see find', 'Every closed day stands under ' . places('Cash, then Closed days') . ', with what came in, what went out and what the vault held. Choose a day to see all of its entries. The list can be downloaded for Excel.', $go('Closed days', 'closed_days.php', true)); }
$know('What does read-only mean?', 'readonly change blocked subscription ended', 'Your institution\'s subscription has ended. You can still sign in, look at records and download them, but not record anything until it is paid.', $go('Subscription', 'subscription.php', can('settings.view')));
$know('Can these reports go to the Bank of Ghana?', 'regulator report return tax gra', 'No. The reports help you run the institution. They are not returns to the Bank of Ghana or the tax authority.', $go('All reports', 'reports.php', $yes('reports_customers.view', 'reports_savings.view', 'reports_loans.view', 'reports_cash.view', 'reports_financial.view')));
$know('How do I find a customer or receipt quickly?', 'search find customer account receipt number phone name', 'Use the search box at the top, or press the / key. Type a name, a number or a phone. You can also ask me, for example: find Ama.', [['Search', 'search.php']], 'how');
$topics[] = ['ask' => 'What can I do with my role?', 'words' => 'role permission allowed access rights work', 'kind' => 'why', 'answer' => static function () use ($t, $me, $done): array {
    $r = q("SELECT DISTINCT r.name FROM user_roles x JOIN roles r ON r.tenant_id = x.tenant_id AND r.id = x.role_id AND r.is_active = 1 WHERE x.tenant_id = ? AND x.user_id = ? ORDER BY r.name", [$t, $me['id']])->fetchAll(PDO::FETCH_COLUMN);
    return ['text' => ($r === [] ? 'You have no role yet.' : 'Your role: ' . implode(', ', $r) . '.') . ($done === [] ? ' Ask your administrator what you need.' : ' Among other things, you can do these:'), 'more' => array_slice(array_column($done, 1), 0, 6), 'links' => [['See every task', 'guide.php']]]; }];
$know('Where do I manage all institutions?', 'institution console super admin owner platform kudix manage several other', 'The KUDIX company does that in its own console, with its own sign-in page and its own accounts. You work for one institution, so you see only that one. Its settings are under Administration.', $go('Settings', 'settings.php', can('settings.view')), 'how');
$topics[] = ['ask' => 'How do I get help from a person?', 'words' => 'support contact call phone problem broken kudix', 'kind' => 'how', 'answer' => can('support.create') ? ['text' => 'Write to KUDIX support under Administration, then Support. Say what you did and what you saw, but never send a password.', 'links' => [['Open Support', 'support.php']]] : ['text' => 'Ask your administrator' . (($w = who_can('support.create')) !== '' ? ' or someone with the role ' . $w : '') . '. They can write to KUDIX support for you.']];

$know('Who sets up the SMS service?', 'sms sms setup sender name key provider connect service', 'KUDIX does it once for all institutions, so you have nothing to connect and no key to enter. Each SMS leaves with the name of your institution as the sender. You choose which SMS go out and their words.', $go('SMS', 'sms_settings.php', can('integrations.view')));
foreach (ASSIST_LEARN as $ask => [$words, $kind, $say, $list, $to]) { if (!$gf && in_array($ask, ['What does each role do?', 'How does a normal day run from morning to evening?'], true)) { continue; } $know($ask, $words, $say, [], $kind); $n = count($topics) - 1; $topics[$n]['answer']['list'] = $fit($list); if ($to !== [] && (($right = ['loan_products.php' => 'loan_products.view', 'day_close.php' => 'periods.view', 'periods.php' => 'periods.view', 'financial_statements.php' => 'reports_financial.view', 'audit_logs.php' => 'audit.view', 'reports.php' => 'reports_loans.view', 'loan_applications.php' => 'loan_applications.view'][$to[0]] ?? null) === null || can($right))) { $topics[$n]['answer']['links'] = [[$to[1], $to[0]]]; } }
// Ways of asking that mean one topic, though most of their words belong to others as well.
$like = ['How do I start a new loan application?' => '~^(?!.*\b(groups?|excel|status)\b).*\b(appl(y|ying)|request)\b.*\bloans?\b~u', 'How many loans can a customer have at once?' => '~\b(two|three|2|3|second|third|another|more than one)\b.*\bloans?\b~u', 'How do I decide whether to give a loan?' => '~\b(know|sure|decide|judge|tell|check)\b.*\b(can|able|afford|will|should)\b.*\b(pay|repay|afford|loan)~u', 'Which files can I download for Excel?' => '~^(?!.*\b(import|bring|upload|many)\b).*\b(export|download)\w*\b.*\b(excel|list|customers|loans|accounts|spreadsheet)\b~u'];
foreach ($topics as &$x) { if (isset($like[$x['ask']])) { $x['like'] = $like[$x['ask']]; } $x['plus'] = ($x['plus'] ?? 0) + (['How many loans can a customer have at once?' => .12, 'What does each role do?' => .1, 'How do I move money that went into the wrong account?' => .12, 'How do I decide whether to give a loan?' => .06][$x['ask']] ?? 0); if (isset(ASSIST_MORE[$x['ask']]) && is_array($x['answer'])) { $x['answer']['list'] = $fit(ASSIST_MORE[$x['ask']]); } } unset($x);

// ------------------------------------------------------------ Records, by number or name, each within what the person may see
/** SQL for customers whose name, number or phone fits what was typed. Wildcards in the text count as ordinary letters. */
$fits = static fn(string $x): array => ['(c.display_name LIKE ? OR c.customer_number = ? OR c.phone = ? OR c.loan_account_number = ?)', ['%' . str_replace(' ', '%', addcslashes($x, '%_\\')) . '%', strtoupper($x), parse_phone($x) ?? $x, $x]];
$book = static function (string $x, string $states = '') use ($t, $perms, $has, $fits): array { if (!$has('savings') || !isset($perms['savings_accounts.view'])) { return []; } [$w, $p] = account_filter($perms['savings_accounts.view']); [$m, $v] = $fits($x); return q("SELECT a.id, a.customer_id, a.account_number, a.status, a.ledger_balance, a.hold_amount, c.display_name, s.name AS product FROM savings_accounts a JOIN customers c ON c.tenant_id = a.tenant_id AND c.id = a.customer_id JOIN savings_products s ON s.tenant_id = a.tenant_id AND s.id = a.savings_product_id WHERE a.tenant_id = ? AND $w AND " . gf_filter('a') . " AND (a.account_number = ? OR $m)" . ($states === '' ? '' : " AND a.status IN ($states)") . " ORDER BY a.account_number = ? DESC, a.status = 'closed', c.display_name, a.id LIMIT 6", [$t, ...$p, $x, ...$v, $x])->fetchAll(); };
$lent = static function (string $x, string $states = '') use ($t, $perms, $has, $fits): array { if (!$has('loans') || !isset($perms['loans.view'])) { return []; } [$w, $p] = loan_filter($perms['loans.view']); [$m, $v] = $fits($x); return q("SELECT l.id, l.customer_id, l.loan_number, l.status, l.principal_outstanding, l.arrears_amount, l.days_overdue, c.display_name FROM loans l JOIN customers c ON c.tenant_id = l.tenant_id AND c.id = l.customer_id WHERE l.tenant_id = ? AND $w AND (l.loan_number = ? OR $m)" . ($states === '' ? '' : " AND l.status IN ($states)") . " ORDER BY l.loan_number = ? DESC, l.status IN ('active','in_arrears') DESC, c.display_name, l.id DESC LIMIT 6", [$t, ...$p, strtoupper($x), ...$v, strtoupper($x)])->fetchAll(); };
$susu = static function (string $x) use ($t, $perms, $has, $fits): array { if (!$has('susu') || !isset($perms['susu_accounts.view'])) { return []; } [$w, $p] = susu_filter($perms['susu_accounts.view']); [$m, $v] = $fits($x); return q("SELECT a.id, a.customer_id, a.account_number, a.status, a.balance, c.display_name FROM susu_accounts a JOIN customers c ON c.tenant_id = a.tenant_id AND c.id = a.customer_id WHERE a.tenant_id = ? AND $w AND (a.account_number = ? OR $m) ORDER BY a.account_number = ? DESC, a.status = 'closed', c.display_name, a.id LIMIT 6", [$t, ...$p, $x, ...$v, $x])->fetchAll(); };
$known = static function (string $x, ?string $scope = null) use ($t, $perms, $fits): array { $scope ??= $perms['customers.view'] ?? null; if ($scope === null) { return []; } [$w, $p] = customer_filter($scope); [$m, $v] = $fits($x); return q("SELECT c.id, c.display_name, c.customer_number, c.status FROM customers c WHERE c.tenant_id = ? AND $w AND $m ORDER BY c.customer_number = ? DESC, c.status = 'closed', c.display_name, c.id LIMIT 6", [$t, ...$p, ...$v, strtoupper($x)])->fetchAll(); };
$card = static fn(int|string $customer, string $title, string $sub, string $to, array $buttons = []): array => ['title' => $title, 'sub' => $sub, 'to' => $to, 'photo' => photo_url($customer), 'buttons' => $buttons];
$state = static fn(string $s): string => ['pending_disbursement' => 'ready to pay out', 'in_arrears' => 'overdue'][$s] ?? str_replace('_', ' ', $s);
$pay = ['deposit' => $has('savings') && can('savings_transactions.deposit') && isset($perms['savings_accounts.view']), 'withdrawal' => $has('savings') && can('savings_transactions.withdraw') && isset($perms['savings_accounts.view'])]; $printable = $has('savings') && isset($perms['savings_accounts.view'], $perms['savings_transactions.view']);
/** What can be done with a savings account or a loan, as buttons. */
$do = [
    'book' => static fn(array $a): array => [...($pay['deposit'] && in_array($a['status'], ['active', 'dormant'], true) ? [['Deposit', $gf ? 'take_deposit.php?number=' . rawurlencode($a['account_number']) : 'counter.php?account=' . rawurlencode($a['account_number']) . '&do=deposit']] : []), ...($pay['withdrawal'] && $a['status'] === 'active' ? [['Withdraw', 'counter.php?account=' . rawurlencode($a['account_number']) . '&do=withdrawal']] : []), ...($printable ? [['Statement', 'statement.php?id=' . $a['id']]] : [])],
    'lent' => static fn(array $l): array => [...(can('loans.repay') && in_array($l['status'], ['active', 'in_arrears'], true) ? [['Take repayment', ($gf ? 'take_deposit' : 'loan_repay') . '.php?number=' . rawurlencode($l['loan_number'])]] : []), ['Statement', 'loan_statement.php?id=' . $l['id']]],
];
/** Accounts, loans and customers with exactly this number. */
$number = static function (string $no) use ($book, $lent, $susu, $known, $card, $state, $do, $cur): ?array {
    foreach ($book($no) as $r) { if ($r['account_number'] === $no) { return ['text' => $r['display_name'] . ', ' . $r['product'] . ', ' . $state($r['status']) . '.', 'rows' => [['Balance', money($r['ledger_balance'], $cur)], ...(bccomp($r['hold_amount'], '0', 4) > 0 ? [['On hold', money($r['hold_amount'], $cur)]] : [])], 'links' => [['Open the account', 'savings_account.php?id=' . $r['id']]], 'cards' => ($b = $do['book']($r)) === [] ? [] : [$card($r['customer_id'], $r['display_name'], $no, 'savings_account.php?id=' . $r['id'], $b)]]; } }
    if (preg_match('~^1\d{11}$~', $no) === 1 && ($r = $known($no)) !== []) { $l = $lent($no, "'active','in_arrears'")[0] ?? null; return ['text' => 'Loan repayment account of ' . $r[0]['display_name'] . '.' . ($l === null ? ' No loan is running.' : ''), 'rows' => $l === null ? [] : [['Loan', $l['loan_number']], ['Principal owed', money($l['principal_outstanding'], $cur)], ['Overdue', money($l['arrears_amount'], $cur)], ['Days late', (string) $l['days_overdue']]], 'links' => [['Balance check', 'balance.php?customer=' . $r[0]['id']]], 'cards' => $l === null ? [] : [$card($r[0]['id'], $r[0]['display_name'], $no, 'loan.php?id=' . $l['id'], $do['lent']($l))]]; }
    foreach ($lent($no) as $r) { if ($r['loan_number'] === $no) { return ['text' => 'Loan of ' . $r['display_name'] . ', ' . $state($r['status']) . '.', 'rows' => [['Principal owed', money($r['principal_outstanding'], $cur)], ['Overdue', money($r['arrears_amount'], $cur)], ['Days late', (string) $r['days_overdue']]], 'links' => [['Open the loan', 'loan.php?id=' . $r['id']]], 'cards' => [$card($r['customer_id'], $r['display_name'], $no, 'loan.php?id=' . $r['id'], $do['lent']($r))]]; } }
    foreach ($susu($no) as $r) { if ($r['account_number'] === $no) { return ['text' => 'Susu account of ' . $r['display_name'] . ', ' . $r['status'] . '.', 'rows' => [['Balance', money($r['balance'], $cur)]], 'links' => [['Open the account', 'susu_account.php?id=' . $r['id']]]]; } }
    return null;
};
/** Customers by name, number or phone. A single one comes with their accounts and loans, and what can be done next. */
$people = static function (string $name) use ($has, $perms, $known, $book, $lent, $susu, $card, $state, $do, $cur): ?array {
    if (mb_strlen($name) < 2 || ($r = $known($name)) === []) { return null; } $same = array_values(array_filter($r, static fn($x) => mb_strtolower($x['display_name']) === mb_strtolower($name))); $r = count($same) === 1 ? $same : $r;
    if (count($r) > 1) { return ['text' => 'I found these customers:', 'cards' => array_map(static fn($x) => $card($x['id'], $x['display_name'], $x['customer_number'] . ($x['status'] !== 'active' ? ', ' . $x['status'] : ''), 'customer.php?id=' . $x['id']), array_slice($r, 0, 5)), 'links' => count($r) > 5 ? [['See all results', 'search.php?q=' . rawurlencode($name)]] : []]; }
    $c = $r[0]; $no = $c['customer_number']; $cards = [$card($c['id'], $c['display_name'], $no . ', ' . $c['status'], 'customer.php?id=' . $c['id'])];
    foreach (array_slice($book($no, "'active','dormant','pending','frozen'"), 0, 2) as $a) { $cards[] = ['title' => $a['product'] . ': ' . money($a['ledger_balance'], $cur), 'sub' => $a['account_number'] . ', ' . $state($a['status']), 'to' => 'savings_account.php?id=' . $a['id'], 'buttons' => $do['book']($a)]; }
    if ($has('loans') && isset($perms['loans.view'])) { $cards[0]['buttons'] = [['Balance check', 'balance.php?customer=' . $c['id']]]; }
    foreach (array_slice($lent($no, "'active','in_arrears'"), 0, 2) as $l) { $cards[] = ['title' => 'Loan: ' . money($l['principal_outstanding'], $cur) . ' principal owed', 'sub' => $l['loan_number'] . ', ' . ((int) $l['days_overdue'] > 0 ? $l['days_overdue'] . ' days late' : 'on time'), 'to' => 'loan.php?id=' . $l['id'], 'buttons' => $do['lent']($l)]; }
    foreach (array_slice(array_filter($susu($no), static fn($a) => $a['status'] !== 'closed'), 0, 1) as $a) { $cards[] = ['title' => 'Susu: ' . money($a['balance'], $cur), 'sub' => $a['account_number'] . ', ' . $a['status'], 'to' => 'susu_account.php?id=' . $a['id'], 'buttons' => []]; }
    return ['text' => 'I found one customer:', 'cards' => $cards];
};

// ------------------------------------------------------------ Work that needs a customer: the assistant asks which one, then opens the page already filled in
$jobs = []; $none = static fn(string $x, string $what, string $want): array => ['text' => "I found no $what for \"$x\" that you can use. Check the spelling, or type the number.", 'want' => $want, 'hint' => 'Name or number', 'more' => [['Stop', 'cancel']]];
$pick = static fn(string $want, string $what, array $cards, string $x): array => $cards === [] ? $none($x, $what, $want) : ['text' => count($cards) === 1 ? 'Here it is. Check that this is the right person.' : 'Which one?', 'cards' => array_slice($cards, 0, 5)] + (count($cards) > 5 ? ['want' => $want, 'hint' => 'More of the name, or the number'] : []);
$to = static fn(array $rows, callable $link, callable $sub): array => array_map(static fn($r) => $card($r['customer_id'] ?? $r['id'], $r['display_name'], $sub($r), $link($r), [['Open the page', $link($r)]]), $rows);
foreach (['deposit' => ["'active','dormant'", $gf ? 'Guaranteed fund deposit for a customer' : 'Deposit for a customer'], 'withdrawal' => ["'active'", $gf ? 'Pay back guaranteed fund to a customer' : 'Withdraw for a customer']] as $k => [$states, $ask]) { if ($pay[$k]) { $jobs[$k] = [$ask, 'account', static fn(string $x): array => $pick($k, $gf ? 'guaranteed fund account' : 'savings account', $to($book($x, $states), static fn($a) => $gf && $k === 'deposit' ? 'take_deposit.php?number=' . rawurlencode($a['account_number']) : 'counter.php?account=' . rawurlencode($a['account_number']) . "&do=$k", static fn($a) => $a['product'] . ', ' . $a['account_number']), $x)]; } }
if ($has('loans') && can('loans.repay') && isset($perms['loans.view'])) { $jobs['repayment'] = ['Loan repayment for a customer', 'loan', static fn(string $x): array => $pick('repayment', 'running loan', $to($lent($x, "'active','in_arrears'"), static fn($l) => ($gf ? 'take_deposit' : 'loan_repay') . '.php?number=' . rawurlencode($l['loan_number']), static fn($l) => $l['loan_number'] . ((int) $l['days_overdue'] > 0 ? ', ' . money($l['arrears_amount'], $cur) . ' late' : ', on time')), $x)]; }
if ($printable) { $jobs['statement'] = ['Statement for a customer', 'account', static fn(string $x): array => $pick('statement', 'account', [...$to($book($x), static fn($a) => 'statement.php?id=' . $a['id'], static fn($a) => $a['product'] . ', ' . $a['account_number']), ...$to($lent($x), static fn($l) => 'loan_statement.php?id=' . $l['id'], static fn($l) => 'Loan ' . $l['loan_number'])], $x)]; }
if (isset($perms['customers.view'])) {
    if ($has('loans') && can('loan_applications.create')) { $jobs['apply'] = ['Loan application for a customer', 'customer', static fn(string $x): array => $pick('apply', 'customer', $to($known($x, $perms['loan_applications.create'] === 'own' ? 'branch' : $perms['loan_applications.create']), static fn($c) => 'loan_apply.php?customer=' . $c['id'], static fn($c) => $c['customer_number'] . ', ' . $c['status']), $x)]; }
    if ($has('savings') && can('savings_accounts.create')) { $jobs['open'] = ['Open a savings account for a customer', 'customer', static fn(string $x): array => $pick('open', 'customer', $to($known($x, $perms['savings_accounts.create']), static fn($c) => 'savings_open.php?customer=' . $c['id'], static fn($c) => $c['customer_number'] . ', ' . $c['status']), $x)]; }
    $jobs['customer'] = ['Look up a customer', 'customer', static fn(string $x): array => $people($x) ?? $none($x, 'customer', 'customer')];
}
$start_job = static fn(string $k): array => ['text' => 'Which customer? Type a name, a phone number or the ' . $jobs[$k][1] . ' number.', 'want' => $k, 'hint' => 'Name or number', 'more' => [['Stop', 'cancel']]];
foreach ($jobs as $k => $j) { $topics[] = ['ask' => $j[0], 'words' => '', 'kind' => 'count', 'plus' => -.6, 'answer' => static fn(): array => $start_job($k)]; }
// The matching "How do I" answers offer the shortcut too.
$short = array_filter(['Take a deposit or pay a withdrawal' => ['deposit', 'withdrawal'], 'Take a loan repayment' => ['repayment'], 'Print a savings statement' => ['statement'], 'Start a new loan application' => ['apply'], 'Open a savings account' => ['open'], 'Correct or update a customer' => ['customer']], static fn($x) => array_intersect($x, array_keys($jobs)) !== []);
foreach ($topics as &$x) { foreach ($short as $what => $names) { if ($x['ask'] === $turn($what)) { $old = $x['answer']; $x['answer'] = static function (string $asked = '') use ($old, $names, $jobs): array { $a = $old($asked); if (($a['links'] ?? []) !== []) { $a['more'] = array_values(array_map(static fn($k) => $jobs[$k][0], array_intersect($names, array_keys($jobs)))); } return $a; }; } } } unset($x);

// ------------------------------------------------------------ Loan calculator, with the institution's own products and rules
$forms = []; $offers = static fn(): array => array_column(q('SELECT p.* FROM loan_products p WHERE p.tenant_id = ? AND p.is_active = 1 ORDER BY p.name, p.id LIMIT 40', [$t])->fetchAll(), null, 'id');
if ($has('loans') && $yes('loans.view', 'loan_applications.view', 'loan_applications.create', 'loan_products.view')) {
    $calc = static function (string $say, string $amount = '', string $term = '', string $product = '', string $rate = '') use ($offers, $cur): array {
        $o = $offers(); if ($o === []) { return ['text' => 'There is no active loan product yet.']; }
        return ['text' => $say, 'form' => ['name' => 'loan', 'button' => 'Calculate', 'fields' => [['name' => 'product', 'label' => 'Product', 'value' => $product, 'options' => array_map(static fn($p) => [(string) $p['id'], $p['name'] . ', ' . $p['min_term'] . ' to ' . $p['max_term'] . ($p['repayment_frequency'] === 'bullet' ? ' months' : ' instalments')], array_values($o))], ['name' => 'amount', 'label' => "Amount in $cur", 'value' => $amount, 'number' => true], ['name' => 'term', 'label' => 'Instalments or months', 'value' => $term, 'number' => true], ...(array_filter($o, static fn($p) => $p['interest_rate'] === null) === [] ? [] : [['name' => 'rate', 'label' => 'Interest rate, percent', 'value' => $rate, 'number' => true]])]]];
    };
    $forms['loan'] = static function () use ($t, $offers, $calc, $today, $cur, $dec): array {
        [$no, $given, $term] = [input('product', 20), input('amount', 20), input('term', 4)]; $p = $offers()[(int) $no] ?? null; $n = parse_money($given, $dec); $again = static fn(string $say): array => $calc($say, $given, $term, $no, input('rate', 12));
        if ($p === null) { return $again('Choose a product.'); } if ($n === null || bccomp($n, '0', 4) <= 0) { return $again('Enter the amount of the loan.'); }
        if (!ctype_digit($term) || (int) $term < (int) $p['min_term'] || (int) $term > (int) $p['max_term'] || paying_count($p, (int) $term) < 1) { return $again($p['name'] . ' runs for ' . $p['min_term'] . ' to ' . $p['max_term'] . ($p['repayment_frequency'] === 'bullet' ? ' months.' : ' instalments.')); }
        try { $p = ['interest_rate' => entered_rate($p, input('rate', 12)) ?? $p['interest_rate']] + $p; } catch (DomainException $bad) { return $again($bad->getMessage()); }
        $x = loan_terms($t, $p, $n, $today, $dec); $spread = fees_total($x, 'spread_over_instalments'); $kept = fees_total($x, 'deduct_at_disbursement'); $before = bcadd(fees_total($x, 'upfront'), fees_total($x, 'before_application'), 4); $plan = loan_plan($x, $n, (int) $term, first_due($x, $today, (int) $term), $spread, $dec);
        $each = array_map(static fn($i) => bcadd(bcadd($i['principal'], $i['interest'], 4), $i['fees'], 4), $plan); $interest = array_reduce($plan, static fn($s, $i) => bcadd($s, $i['interest'], 4), '0'); $total = array_reduce($each, static fn($s, $i) => bcadd($s, $i, 4), '0'); $last = count($each) - 1; $same = $last > 0 && bccomp($each[0], $each[$last - 1], 4) === 0;
        return ['text' => 'An estimate for ' . money($n, $cur) . ' with ' . $p['name'] . ', if it were paid out on ' . show_date($today) . ':', 'rows' => [
            ...($last === 0 ? [['One payment on ' . show_date($plan[0]['due']), money($each[0], $cur)]] : [[count($each) . ' payments, ' . mb_strtolower(LOAN_FREQUENCY[$p['repayment_frequency']]), $same ? money($each[0], $cur) : money($each[0], $cur) . ' first'], ...(bccomp($each[$last], $each[0], 4) !== 0 ? [['Last payment', money($each[$last], $cur)]] : []), ['First due', show_date($plan[0]['due'])], ['Last due', show_date($plan[$last]['due'])]]),
            ['Interest rate', rate_words($p)], ['Interest', money($interest, $cur)], ...(bccomp($spread, '0', 4) > 0 ? [['Fees in the payments', money($spread, $cur)]] : []), ['To pay back in all', money($total, $cur)], ...(bccomp($before, '0', 4) > 0 ? [['Fees to pay before', money($before, $cur)]] : []), ...(bccomp($kept, '0', 4) > 0 ? [['Fees taken from the loan', money($kept, $cur)], ['Customer receives', money(bcsub($n, $kept, 4), $cur)]] : [])],
            'more' => [['Another amount', 'Calculate a loan'], ...(can('loan_applications.create') ? ['How do I start a new loan application?'] : [])]];
    };
    $topics[] = ['ask' => 'Calculate a loan', 'words' => 'calculator instalment interest estimate simulate work out', 'kind' => 'count', 'answer' => static fn(string $asked = ''): array => $calc('Choose a product, then the amount and the number of instalments.', preg_match('~(?:ghs|gh¢|₵|of|borrow\w*|for)\s*(\d[\d,]*(?:\.\d{1,2})?)(?!\s*(?:month|week|day|instal|time)|[\d,.]*\d)~iu', $asked, $m) === 1 ? $m[1] : '', preg_match('~(\d{1,3})\s*(?:month|week|day|instal|time)~i', $asked, $m) === 1 ? $m[1] : '')]; $facts[] = 'Calculate a loan';
}

// ------------------------------------------------------------ What waits for this person
$todo = static function () use ($t, $me, $perms, $within, $many, $has, $yes, $today, $gf): array {
    $r = []; $count = static fn(string $sql, array $p): int => (int) q("SELECT COUNT(*) $sql", $p)->fetchColumn(); $open = "(expires_at IS NULL OR expires_at > UTC_TIMESTAMP())"; $add = static function (int $n, string $one, string $more, string $page) use (&$r, $many): void { if ($n > 0) { $r[] = [$many($n, $one, $more), $page]; } };
    foreach ($gf ? ['take_deposit.php' => ["'savings.deposit','loan.repayment'", $yes('savings_transactions.deposit', 'loans.repay')], 'counter.php' => ["'savings.withdrawal'", $has('savings') && can('savings_transactions.withdraw')]] : ['counter.php' => ["'savings.deposit','savings.withdrawal','savings.transfer'", $has('savings') && $yes('savings_transactions.deposit', 'savings_transactions.withdraw', 'savings_transactions.transfer')], 'loan_repay.php' => ["'loan.repayment'", $has('loans') && can('loans.repay')]] as $page => [$codes, $may]) { if ($may) { $add($count("FROM approval_requests WHERE tenant_id = ? AND requested_by = ? AND status = 'approved' AND action_code IN ($codes) AND $open", [$t, $me['id']]), 'approved request for you to finish', 'approved requests for you to finish', $page); } }
    if ($has('savings') && can('teller_sessions.open')) { $s = one("SELECT s.business_date FROM teller_sessions s JOIN tellers l ON l.tenant_id = s.tenant_id AND l.id = s.teller_id WHERE s.tenant_id = ? AND l.user_id = ? AND s.status = 'open' ORDER BY s.id LIMIT 1", [$t, $me['id']]); if ($s !== null && $s['business_date'] < $today) { $r[] = ['Your till is still open for ' . show_date($s['business_date']), 'till.php']; } }
    if (isset($perms['approvals.view']) && can('approvals.approve')) { [$w, $p] = $within($perms['approvals.view'], 'branch_id', 'requested_by'); $add($count("FROM approval_requests WHERE tenant_id = ? AND requested_by <> ? AND status = 'pending' AND $open AND $w", [$t, $me['id'], ...$p]), 'request waits for approval', 'requests wait for approval', 'approvals.php'); }
    if ($has('loans') && isset($perms['loan_applications.view']) && can('loan_applications.approve')) { [$w, $p] = application_filter($perms['loan_applications.view']); $add($count("FROM loan_applications a LEFT JOIN loan_product_stages s ON s.tenant_id = a.tenant_id AND s.id = a.current_stage_id WHERE a.tenant_id = ? AND a.status = 'in_review' AND a.created_by <> ? AND (s.role_id IS NULL OR s.role_id IN (SELECT role_id FROM user_roles WHERE tenant_id = a.tenant_id AND user_id = ? AND (valid_from IS NULL OR valid_from <= UTC_DATE()) AND (valid_to IS NULL OR valid_to >= UTC_DATE()))) AND $w", [$t, $me['id'], $me['id'], ...$p]), 'loan application for your role', 'loan applications for your role', 'loan_applications.php?mine=1'); }
    if (isset($perms['customers.view']) && can('kyc.review')) { [$w, $p] = customer_filter($perms['customers.view']); $add($count("FROM customers c WHERE c.tenant_id = ? AND c.kyc_status = 'submitted' AND $w", [$t, ...$p]), 'customer\'s KYC to check', 'customers\' KYC to check', 'customers.php?kyc=submitted'); }
    if ($has('expenses') && isset($perms['expenses.post'])) { [$w, $p] = $within($perms['expenses.post'], 'branch_id', 'created_by'); $add($count("FROM expenses WHERE tenant_id = ? AND status = 'approved' AND $w", [$t, ...$p]), 'approved expense to pay', 'approved expenses to pay', 'expenses.php'); }
    if ($has('loans') && ($perms['loans.view'] ?? '') === 'own') { $add($count("FROM loans l WHERE l.tenant_id = ? AND l.status IN ('active','in_arrears') AND l.days_overdue > 0 AND l.officer_user_id = ?", [$t, $me['id']]), 'of your loans is late', 'of your loans are late', 'loans.php?late=1'); }
    return $r;
};

// ------------------------------------------------------------ Messages that name a number, a customer or a piece of work
$first = static function (string $text) use ($number, $people, $jobs, $topics, $forms, $known): ?array {
    $q = trim((string) preg_replace('~[?.! ]*( (please|thanks|thank you))?[?.! ]*$~iu', '', $text)); $named = '(?:for|by|from|of|to|into) (?!an? |my |all |the |this |every )([\p{L}\d][\p{L}\d .\'-]{1,60})';
    if (isset($forms['loan']) && preg_match('~\b(calculat\w*|work(ing)? out|estimate|simulate)\b.*\b(loan|instal|repay|borrow|interest)|\bloan calculator\b|\bhow much (would|will)\b.*\b(loan|borrow\w*|pay back)\b|^(a )?(loan|borrow\w*) (of )?(ghs ?)?\d[\d,.]*( (for|over) \d+.*)?$~iu', $q) && !preg_match('~\b(explain|formula|compound|simple interest|difference|mean(s|ing)?|why)\b~i', $q)) { foreach ($topics as $x) { if ($x['ask'] === 'Calculate a loan') { return $x['answer']($q) + ['last' => $x['ask'], 'known' => true, 'guess' => true]; } } }
    if (preg_match('~^(?:please |kindly )?(?:i (?:want|need|would like) to |let me |help me (?:to )?|can you |what(?: is|\'s) )?(?:make |take |do |record |pay |print |show(?: me)? |get |start |open )?(?:an? |the )?(?:new )?(gf deposit|deposits?|withdraw(?:al)?|loan repayment|repayment|repay|statement|loan balance|gf balance|balance|loan application|savings account)(?: of)?(?: (?:ghs|gh¢|₵)? ?\d[\d,.]*(?= (?:for|by|from|to|into) ))? ' . $named . '$~iu', $q, $m)) {
        $job = ['gf deposit' => 'deposit', 'loan balance' => 'customer', 'gf balance' => 'customer', 'deposit' => 'deposit', 'deposits' => 'deposit', 'withdraw' => 'withdrawal', 'withdrawal' => 'withdrawal', 'loan repayment' => 'repayment', 'repayment' => 'repayment', 'repay' => 'repayment', 'statement' => 'statement', 'balance' => 'customer', 'loan application' => 'apply', 'savings account' => 'open'][mb_strtolower($m[1])];
        if (isset($jobs[$job]) && preg_match('~^(customers?|clients?|someone|somebody|people|money|today|yesterday|last|month)\b~i', $m[2]) !== 1) { $no = strtoupper(trim($m[2])); return ($job === 'customer' && preg_match('~\d{4}~', $no) ? $number($no) : null) ?? $jobs[$job][2](trim($m[2])); }
    }
    if (preg_match('~(?<![\w-])((?=[A-Za-z-]*\d{3})[A-Za-z]{0,3}-?\d{4,14})(?![\w-])~', $text, $m)) { $a = $number(strtoupper($m[1])); if ($a !== null) { return $a; } $short = ['lost' => preg_match('~^\d{1,6}$~', $m[1]) === 1]; $a = $people($m[1]); return $short + ($a ?? ['text' => 'I found no account, loan or customer with the number ' . $m[1] . ' that you may see. Check the number, or search for it.', 'links' => [['Search', 'search.php?q=' . rawurlencode($m[1])]]]); }
    if (preg_match('~^(?:please )?(?:find|search(?: for)?|look (?:for|up)|open|show(?: me)?)(?: the)?(?: customer| client)?(?: named| called)? ([\p{L}][\p{L} .\'-]{1,60})\??$~iu', $text, $m) && !preg_match('~\b(how|what|why|where|when|who|a|an|my|all|task|account|accounts|loan|loans|till|report|reports|customer|customers|the|late|today)\b~i', $m[1])) { return $people(trim($m[1])) ?? (preg_match('~^(please )?(open|show)~i', $text) ? null : ['text' => 'I found no customer called "' . trim($m[1]) . '" that you may see. Check the spelling, or search everything.', 'lost' => true, 'links' => [['Search', 'search.php?q=' . rawurlencode(trim($m[1]))]]]); }
    return null;
};
$else = static fn(string $text): ?array => count(explode(' ', $text)) < 5 ? $people(trim((string) preg_replace('~^(who is|customer|balance (of|for))\s+|[?.!]+$~iu', '', $text))) : null;

/** Names of customers of this institution that a text holds, in full or as first and last name. They are taken out before the text goes to the AI. */
$private = static fn(string $x): array => array_values(array_filter(array_merge([], ...array_map(static fn($r) => [$r['display_name'], $r['short']], q("SELECT c.display_name, CONCAT(i.first_name, ' ', i.last_name) AS short FROM customers c LEFT JOIN customer_individuals i ON i.tenant_id = c.tenant_id AND i.customer_id = c.id WHERE c.tenant_id = ? AND (LOCATE(c.display_name, ?) > 0 OR LOCATE(CONCAT(i.first_name, ' ', i.last_name), ?) > 0) LIMIT 20", [$t, $x, $x])->fetchAll())), static fn($n) => $n !== null && mb_strlen($n) > 3));

// ------------------------------------------------------------ First suggestions: this page, then this person's work
$page = input('page', 60); $page = ['customer.php' => 'customers.php', 'loan.php' => 'loans.php', 'loan_application.php' => 'loan_applications.php', 'savings_account.php' => 'savings_accounts.php', 'expenses.php' => 'expense.php?new=1', 'expense.php' => 'expense.php?new=1', 'journals.php' => 'journal_new.php', 'staff_member.php' => 'staff.php', 'payments.php' => 'payment_new.php', 'susu_accounts.php' => 'susu_open.php', 'fixed_deposits.php' => 'deposit_open.php'][$page] ?? $page;
$here = array_column(array_filter($done, static fn($x) => strtok($x[0], '?') === strtok($page, '?')), 1); $about = array_column(array_filter($topics, static fn($x) => is_array($x['answer']) && $x['ask'] !== 'Why can I not see a page or menu?' && in_array($page, array_column($x['answer']['links'] ?? [], 1), true)), 'ask');
$liked = array_values(array_intersect(['What is waiting for approval?', 'Is my till open, and what should it hold?', 'How much susu cash do I hold?', 'Which customers are late with their loans?', $gf ? 'How much was paid into the guaranteed fund today?' : 'How much was deposited and withdrawn today?', 'How many customers do we have?'], $facts));
if (one("SELECT id FROM tellers WHERE tenant_id = ? AND user_id = ? AND status = 'active'", [$t, $me['id']]) === null) { $liked = array_diff($liked, ['Is my till open, and what should it hold?']); }
if (one("SELECT id FROM cash_accounts WHERE tenant_id = ? AND custodian_user_id = ? AND cash_type = 'collector'", [$t, $me['id']]) === null) { $liked = array_diff($liked, ['How much susu cash do I hold?']); }
$quick = array_column($jobs, 0); if (in_array('Calculate a loan', $facts, true) && can('loan_applications.create')) { array_unshift($quick, 'Calculate a loan'); }
$start = array_slice(array_values(array_unique([...array_slice($here, 0, 1), ...array_slice($about, 0, 1), ...array_slice($quick, 0, 2), ...array_slice($liked, 0, 2), 'What can I do with my role?', ...$here, ...$liked])), 0, 5);
chat_run($topics, ['hello' => 'Hello ' . strtok((string) $me['full_name'], ' ') . '. Ask me how to do something, for figures of any day or month, or say what you want to do, for example "deposit for Ama".', 'start' => $start, 'todo' => $todo, 'first' => $first, 'else' => $else, 'tasks' => array_map(static fn($j) => $j[2], $jobs), 'forms' => $forms, 'today' => $today, 'ai' => ai_for($topics, $private), 'ideas' => ['Write a polite reminder about a late payment'], 'help' => ['text' => 'I do not know that. Try other words, such as "take a deposit" or "late customers".', 'links' => [['See every task', 'guide.php']]]]);

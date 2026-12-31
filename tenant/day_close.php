<?php
declare(strict_types=1);
/**
 * KUDIX MICRO BANKING: tenant/day_close.php
 * Close the business day: interest, monthly fees, dormant accounts, expiries and balance checks.
 * Permission: periods.view; periods.close for the whole institution; teller_sessions.approve to close a till someone left open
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
                         r.name AS role_name, 'Africa/Accra' AS timezone, 20 AS session_idle_minutes, (SELECT setting_value FROM platform_settings WHERE setting_key = 'platform_two_factor') AS require_two_factor, 12 AS password_min_length, 0 AS password_expiry_days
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
    if ($a['must_change_password'] || $expired) { return 'Change your password to continue.'; }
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
/**
 * Asks for the password again before a sensitive change, such as staff access, roles or provider keys. It guards a computer that was left open.
 * One answer counts for 15 minutes, and signing in counts as an answer. What was filled in is kept and sent on. Call it after csrf_check(), and not on forms that send files.
 */
function confirm_person(): void
{
    global $db; $a = $GLOBALS['kudixAccount']; if (time() - (int) ($_SESSION['proved_at'] ?? 0) < 900) { return; } $wrong = false;
    if (is_string($_POST['kudix_password'] ?? null)) {
        if (password_verify($_POST['kudix_password'], (string) q('SELECT password_hash FROM ' . (KUDIX_IS_TENANT ? 'users' : 'platform_admins') . ' WHERE id = ?', [$a['id']])->fetchColumn())) { $_SESSION['proved_at'] = time(); unset($_SESSION['confirm_fails'], $_POST['kudix_password']); return; }
        $wrong = true; audit('password.confirm_failed', 'denied');
        if (($_SESSION['confirm_fails'] = ($_SESSION['confirm_fails'] ?? 0) + 1) >= 5) { q("UPDATE auth_sessions SET revoked_at = UTC_TIMESTAMP(), revoke_reason = 'password checks failed' WHERE id = ?", [$a['session_id']]); redirect('login.php'); }
    }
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
/** The institution's own colour for buttons, links and highlights. */
function brand_style(): string
{
    $c = (string) ($GLOBALS['kudixAccount']['brand_primary'] ?? '');
    if (!preg_match('/^#[0-9a-f]{6}$/i', $c)) { return ''; }
    $rgb = array_map('hexdec', str_split(substr($c, 1), 2)); $dark = implode(',', array_map(static fn($v) => (int) ($v * .78), $rgb)); $light = static fn(float $x): string => implode(',', array_map(static fn($v) => (int) ($v + (255 - $v) * $x), $rgb));
    return '<style nonce="' . KUDIX_NONCE . '">:root{--k-royal:' . $c . ';--k-royal-dark:rgb(' . $dark . ');--bs-link-color-rgb:' . implode(',', $rgb) . ';--bs-link-hover-color-rgb:' . $dark . '}@media screen{:root[data-theme=dark]{--k-royal:rgb(' . $light(.5) . ');--k-royal-dark:rgb(' . $light(.65) . ');--k-solid:' . $c . ';--k-solid-dark:rgb(' . $dark . ');--bs-link-color-rgb:' . $light(.5) . ';--bs-link-hover-color-rgb:' . $light(.65) . '}}</style>';
}
/** Address of a shared static file. It changes when the file changes, so browsers never use an old copy. */
function asset(string $path): string { return '../assets/' . $path . '?v=' . (int) @filemtime(dirname(__DIR__) . '/assets/' . $path); }
/** Light or dark, as this person chose with the button in the top bar. The choice is kept in the browser. Sign-in pages always look the same. */
function theme_mark(): string { return ($_COOKIE['kudix_theme'] ?? '') === 'dark' ? ' data-theme="dark"' : ''; }
function html_head(string $title, bool $own = true): void
{
    echo '<!doctype html><html lang="en"' . ($own ? '' : theme_mark()) . '><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="theme-color" content="#003728"><title>' . e($title) . ' | KUDIX Micro Banking</title><link rel="icon" type="image/png" sizes="48x48" href="' . asset('images/icon-48.png') . '"><link rel="icon" type="image/png" sizes="192x192" href="' . asset('images/icon-192.png') . '"><link rel="apple-touch-icon" href="' . asset('images/icon-192.png') . '"><link rel="preload" href="../assets/vendor/onest/onest-latin.woff2" as="font" type="font/woff2" crossorigin>'
        . '<link rel="stylesheet" href="../assets/vendor/bootstrap/bootstrap.min.css"><link rel="stylesheet" href="../assets/vendor/fontawesome/css/all.min.css"><link rel="stylesheet" href="' . asset('css/kudix.css') . '">' . brand_style() . '</head>';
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
    return '<link rel="stylesheet" href="' . asset('css/chat.css') . '"><div class="k-chat k-noprint" id="chat"' . ($answers === null ? ' data-key="' . substr(hash('sha256', 'chat' . csrf_token()), 0, 16) . '"' : '') . ' hidden><button type="button" class="k-chat-open" id="chatOpen" aria-expanded="false" aria-controls="chatBox" aria-label="Ask the KUDIX assistant" title="Ask the KUDIX assistant">' . $icon('comment-dots') . '</button>'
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
        ['I forgot my password', 'reset lost password remember', 'Choose "Forgot your password?" and enter your institution code and your username or email address. KUDIX sends a link to your own email address, and you choose a new password with it. The link works for 30 minutes. If nothing arrives, look in the spam folder. If no email address is recorded for you, ask your administrator to add it to your staff record.', [['Forgot your password?', 'forgot_password.php']]],
        ['What is the institution code?', 'institution code short name', 'It is the short code of your institution. Your administrator gave it to you with your username, and it is the same for all your colleagues.', []],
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
/** Whether the short menu is grouped by category, as for the General Manager and the accountant. An officer has few pages and sees them side by side. */
function menu_grouped(): bool { return can('approvals.approve') || can('loan_applications.approve'); }
/** Loan applications that the signed-in person may approve or refuse now, oldest first. Never those they made or assessed. The members of a group loan are one entry. */
function loans_to_decide(int $t): array
{
    $a = $GLOBALS['kudixAccount']; $s = $a['permissions']['loan_applications.approve'] ?? null; if ($s === null || !in_array('loans', $a['modules'], true)) { return []; } $ids = $a['branch_ids'] ?: [0]; $me = $a['id'];
    return q("SELECT MIN(a.id) AS id, a.group_loan_id, MIN(COALESCE(g.reference, a.application_number)) AS application_number, SUM(a.requested_amount) AS requested_amount, MIN(a.submitted_at) AS submitted_at, MIN(COALESCE(g.customer_id, a.customer_id)) AS customer_id, MIN(COALESCE(y.display_name, c.display_name)) AS display_name, COUNT(*) AS members, MIN(p.name) AS product, MIN(u.full_name) AS maker FROM loan_applications a LEFT JOIN group_loans g ON g.tenant_id = a.tenant_id AND g.id = a.group_loan_id LEFT JOIN customers y ON y.tenant_id = g.tenant_id AND y.id = g.customer_id JOIN customers c ON c.tenant_id = a.tenant_id AND c.id = a.customer_id JOIN loan_products p ON p.tenant_id = a.tenant_id AND p.id = a.loan_product_id LEFT JOIN users u ON u.tenant_id = a.tenant_id AND u.id = a.created_by LEFT JOIN loan_product_stages s ON s.tenant_id = a.tenant_id AND s.id = a.current_stage_id
        WHERE a.tenant_id = ? AND a.status = 'in_review' AND a.created_by <> ? AND (s.role_id IS NULL OR s.role_id IN (SELECT r.role_id FROM user_roles r WHERE r.tenant_id = a.tenant_id AND r.user_id = ? AND (r.valid_from IS NULL OR r.valid_from <= UTC_DATE()) AND (r.valid_to IS NULL OR r.valid_to >= UTC_DATE()))) AND NOT EXISTS (SELECT 1 FROM loan_assessments z WHERE z.tenant_id = a.tenant_id AND z.loan_application_id = a.id AND z.assessed_by = ? AND z.created_at >= a.submitted_at) AND NOT EXISTS (SELECT 1 FROM loan_approvals z WHERE z.tenant_id = a.tenant_id AND z.loan_application_id = a.id AND z.decided_by = ? AND z.decision = 'approved' AND z.created_at >= a.submitted_at)"
        . ($s === 'tenant' ? '' : ' AND a.branch_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')') . ' GROUP BY a.group_loan_id, IF(a.group_loan_id IS NULL, a.id, 0) ORDER BY MIN(a.submitted_at), MIN(a.id) LIMIT 100', [$t, $me, $me, $me, $me, ...($s === 'tenant' ? [] : $ids)])->fetchAll();
}
/** Frame for signed-in pages: top bar with menus, then the page. A page about one customer passes [ID, name] to show the picture beside the title. Items before the first heading stand alone; the others open from their heading. */
function page_start(string $title, string $lead = '', ?array $customer = null): void
{
    $a = $GLOBALS['kudixAccount']; $here = basename((string) $_SERVER['SCRIPT_NAME']); $gf = KUDIX_IS_TENANT && gf_only();
    $menu = KUDIX_IS_TENANT
        ? [['dashboard.php', 'Dashboard', 'gauge-high', 'dashboard.view'], $gf ? ['take_deposit.php', 'Deposits', 'money-bill-transfer', ['savings_transactions.deposit', 'loans.repay']] : ['counter.php', 'Counter', 'money-bill-transfer', ['savings_transactions.deposit', 'savings_transactions.withdraw', 'savings_transactions.transfer'], 'savings'], ['customers.php', 'Customers', 'address-book', 'customers.view'], ['balance.php', 'Balance check', 'scale-balanced', 'loans.view', 'loans'], ['approvals.php', 'Approvals', 'circle-check', 'approvals.view'],
            ['', $gf ? 'Guaranteed fund' : 'Savings'], ['savings_accounts.php', $gf ? 'Guaranteed fund accounts' : 'Savings accounts', $gf ? 'shield-halved' : 'piggy-bank', 'savings_accounts.view', 'savings'], ['savings_transactions.php', $gf ? 'Guaranteed fund transactions' : 'Transactions', 'receipt', 'savings_transactions.view', 'savings'], ...($gf ? [['counter.php', 'Guaranteed fund withdrawal', 'hand-holding-dollar', 'savings_transactions.withdraw', 'savings']] : []), ['fixed_deposits.php', 'Fixed deposits', 'vault', 'fixed_deposits.view', 'fixed_deposits'], ['savings_products.php', 'Savings products', 'sliders', 'savings_products.view', 'savings'], ['deposit_products.php', 'Deposit products', 'list-check', 'fixed_deposits.edit', 'fixed_deposits'],
            ['', 'Cash'], ['till.php', 'My till', 'cash-register', 'teller_sessions.open', 'savings'], ...($gf ? [] : [['take_deposit.php', 'Guaranteed fund and loan deposits', 'money-bill-transfer', ['savings_transactions.deposit', 'loans.repay'], 'loans']]), ['call_over.php', 'Call over report', 'clipboard-check', 'deposit_checks.view'], ['cash.php', 'Tills and vaults', 'cash-register', ['tellers.view', 'cash.view', 'teller_sessions.view'], 'savings'], ['cash_book.php', 'Cash book', 'book', 'cash.view', 'savings'], ['deposit_reconcile.php', 'Deposit reconciliation', 'check-double', 'deposit_checks.view'], ['transfer.php', 'Transfer a wrong entry', 'right-left', 'fund_transfers.create'], ['day_close.php', 'Day close', 'calendar-check', 'periods.view'], ['payments.php', 'Payments', 'mobile-screen', 'payments.view', 'payments'], ['payment_reconcile.php', 'Provider reconciliation', 'right-left', 'payments.reconcile', 'payments'],
            ['', 'Susu'], ['collect.php', 'Collect', 'hand-holding-dollar', 'susu_collections.create', 'susu'], ['susu_payout.php', 'Pay out', 'money-bill-wave', 'susu_payouts.create', 'susu'], ['susu_accounts.php', 'Susu accounts', 'book-open', 'susu_accounts.view', 'susu'], ['remittances.php', 'Collector cash', 'wallet', 'remittances.view', 'susu'], ['routes.php', 'Routes', 'route', 'routes.view', 'susu'], ['field_monitor.php', 'Field monitor', 'satellite-dish', 'susu_collections.view', 'susu'], ['susu_report.php', 'Susu report', 'chart-column', 'susu_collections.view', 'susu'], ['susu_products.php', 'Susu products', 'list-check', 'susu_products.view', 'susu'],
            ['', 'Loans'], ['loan_applications.php', 'Applications', 'file-signature', 'loan_applications.view', 'loans'], ...(can('loans.approve') || can('reports_cash.view') ? [['disbursements.php', 'Disbursement', 'money-check-dollar', 'loans.view', 'loans']] : []), ['loans.php', 'Loans', 'hand-holding-hand', 'loans.view', 'loans'], ['groups.php', 'Groups', 'people-group', 'customers.view', 'loans'], ['loan_repay.php', $gf ? 'Pay off from guaranteed fund' : 'Take repayment', 'coins', $gf ? ['loans.repay', 'loans.approve'] : 'loans.repay', 'loans'], ['credit_officers.php', 'Officers and PAR', 'user-tie', 'loans.view', 'loans'], ['loan_report.php', 'Loan report', 'chart-pie', 'loans.view', 'loans'], ['loan_products.php', 'Loan products', 'sliders', 'loan_products.view', 'loans'],
            ['', 'Agents'], ['agent_desk.php', 'Serve customers', 'store', 'agent_services.create', 'agents'], ['agent_settle.php', 'Settle with agent', 'handshake', 'agent_settlements.create', 'agents'], ['agents.php', 'Agents', 'shop', 'agents.view', 'agents'], ['field_monitor.php', 'Field monitor', 'satellite-dish', 'agents.view', 'agents'], ['agent_report.php', 'Agent report', 'chart-line', 'agents.view', 'agents'], ['agent_rules.php', 'Agent services', 'percent', 'agents.view', 'agents'],
            ['', 'Expenses'], ['expenses.php', 'Expenses', 'file-invoice-dollar', 'expenses.view', 'expenses'], ['other_income.php', 'Other income', 'circle-dollar-to-slot', 'other_income.view', 'expenses'], ['budgets.php', 'Budgets', 'bullseye', 'budgets.view', 'expenses'], ['expense_report.php', 'Spending report', 'chart-column', 'expenses.view', 'expenses'], ['expense_setup.php', 'Categories and suppliers', 'tags', 'expenses.view', 'expenses'],
            ['', 'Accounting'], ['accounting.php', 'Accounting overview', 'scale-balanced', ['journals.view', 'accounts.view', 'reports_financial.view'], 'accounting'], ['journals.php', 'Journals', 'book-journal-whills', 'journals.view', 'accounting'], ['chart_of_accounts.php', 'Chart of accounts', 'sitemap', 'accounts.view', 'accounting'], ['financial_statements.php', 'Financial statements', 'file-lines', 'reports_financial.view', 'accounting'], ...(can('cash.transfer') || can('cash.approve') || can('reports_cash.view') ? [['vault.php', 'Vault', 'vault', 'cash.view', 'savings']] : []), ['bank_accounts.php', 'Bank accounts', 'building-columns', 'bank_accounts.view', 'accounting'], ['reconciliations.php', 'Reconciliations', 'check-double', 'reconciliations.view', 'accounting'], ['cash_differences.php', 'Shortages and overages', 'plus-minus', 'journals.view', 'accounting'], ['loan_provisions.php', 'Loan provisions', 'umbrella', 'journals.view', 'accounting'], ['interest_corrections.php', 'Interest corrections', 'pen-to-square', 'savings_interest.post', 'accounting'], ['periods.php', 'Periods', 'calendar-days', 'periods.view', 'accounting'], ['posting_accounts.php', 'Posting accounts', 'arrows-split-up-and-left', 'gl_mappings.view', 'accounting'],
            ['', 'Reports'], ['reports.php', 'All reports', 'chart-column', ['reports_customers.view', 'reports_savings.view', 'reports_loans.view', 'reports_cash.view', 'reports_financial.view']], ['analytics.php', '12-month trends', 'chart-line', ['reports_customers.view', 'reports_savings.view', 'reports_loans.view', 'reports_financial.view']],
            ['', 'Administration'], ['branches.php', 'Branches', 'code-branch', 'branches.view'], ['areas.php', 'Areas', 'map-location-dot', 'areas.view'], ['staff.php', 'Staff', 'users', 'staff.view'], ['security_check.php', 'Security check', 'shield-halved', ['staff.view', 'audit.view']], ['roles.php', 'Roles', 'user-shield', 'roles.view'], ['settings.php', 'Settings', 'gear', 'settings.view'], ['rules.php', 'Rules', 'list-check', 'settings.view'], ['subscription.php', 'Subscription', 'file-invoice', 'settings.view'], ['messages.php', 'Messages', 'message', 'messages.view'], ['sms_settings.php', 'SMS', 'comment-sms', 'integrations.view'], ['integrations.php', 'Connections', 'plug', 'integrations.view', 'payments'], ['support.php', 'Support', 'life-ring', 'support.view'], ['audit_logs.php', 'Audit log', 'clipboard-list', 'audit.view']]
        : [['dashboard.php', 'Dashboard', 'gauge-high', 'platform_dashboard.view'], ['tenants.php', 'Institutions', 'building-columns', 'platform_tenants.view'],
            ['', 'Revenue'], ['subscriptions.php', 'Subscriptions', 'rotate', 'platform_subscriptions.view'], ['billing.php', 'Billing', 'file-invoice', 'platform_billing.view'], ['plans.php', 'Plans', 'layer-group', 'platform_plans.view'], ['reports.php', 'Reports', 'chart-column', 'platform_reports.view'],
            ['', 'Support'], ['tickets.php', 'Support tickets', 'life-ring', 'platform_tickets.view'], ['support_access.php', 'Support access', 'key', 'platform_support_access.view'], ['announcements.php', 'Announcements', 'bullhorn', 'platform_announcements.view'], ['institution_emails.php', 'Emails to institutions', 'envelope', 'platform_settings.view'],
            ['', 'Administration'], ['admins.php', 'Platform team', 'users-gear', 'platform_admins.view'], ['sms_settings.php', 'SMS', 'comment-sms', 'platform_settings.view'], ['providers.php', 'Providers', 'plug', 'platform_settings.view'], ['ai_settings.php', 'Assistant', 'comment-dots', 'platform_settings.view'], ['health.php', 'System health', 'heart-pulse', 'platform_settings.view'], ['settings.php', 'Settings', 'gear', 'platform_settings.view'], ['audit_logs.php', 'Audit log', 'clipboard-list', 'platform_audit.view']];
    // An institution that works only with loans and the guaranteed fund sees a short menu. Every other page stands on Find a task.
    $GLOBALS['kudixPages'] = []; if ($gf) {
        $all = []; $under = ''; foreach ($menu as $m) { if ($m[0] === '') { $under = $m[1]; continue; } $all[$m[0]] ??= $m; $GLOBALS['kudixPages'][$under !== '' ? $under : 'Everyday'][$m[0]] = $m; } $menu = [];
    $lists = menu_grouped() ? ['' => ['dashboard.php' => '', 'take_deposit.php' => 'Deposit'],
        'Customers' => ['customers.php' => 'All customers', 'groups.php' => 'Groups', 'balance.php' => 'Reconcile', 'counter.php' => '', 'savings_accounts.php' => '', 'savings_transactions.php' => ''],
        'Loans' => ['loan_applications.php' => 'Loan applications', 'disbursements.php' => '', 'loans.php' => 'All loans', 'loan_repay.php' => '', 'credit_officers.php' => '', 'loan_products.php' => ''],
        'Cash' => ['cash.php' => 'Tills', 'till.php' => '', 'call_over.php' => 'Call over', 'transfer.php' => ''],
        'Closing' => ['day_close.php' => '', 'periods.php' => 'Month/year close'],
        'Accounts' => ['expenses.php' => '', 'other_income.php' => '', 'vault.php' => '', 'bank_accounts.php' => '', 'cash_book.php' => '', 'journals.php' => '', 'chart_of_accounts.php' => '', 'financial_statements.php' => ''],
        'Settings' => ['branches.php' => '', 'areas.php' => '', 'staff.php' => '', 'roles.php' => '', 'settings.php' => '', 'sms_settings.php' => '', 'audit_logs.php' => ''],
        'More' => ['approvals.php' => '', 'reports.php' => 'Reports', 'support.php' => '']]
        : ['' => ['dashboard.php' => '', 'take_deposit.php' => 'Deposit', 'counter.php' => 'Withdrawal', 'customers.php' => '', 'groups.php' => 'Groups', 'loan_applications.php' => 'Applications', 'loans.php' => '', 'credit_officers.php' => 'PAR', 'call_over.php' => 'Call over', 'balance.php' => 'Reconcile', 'day_close.php' => ''],
        'More' => ['till.php' => '', 'savings_accounts.php' => '', 'savings_transactions.php' => '', 'loan_repay.php' => '', 'loan_products.php' => '', 'reports.php' => 'Reports', 'support.php' => '']];
    foreach ($lists as $under => $list) { if ($under !== '') { $menu[] = ['', $under]; } foreach ($list as $to => $as) { if (isset($all[$to])) { $menu[] = [$to, $as !== '' ? $as : $all[$to][1]] + $all[$to]; } } }
    $menu[] = ['guide.php', 'All tasks', 'circle-question', null];
    }
    $new = KUDIX_IS_TENANT
        ? [['customer_add.php', 'Customer', 'user-plus', 'customers.create'], ['savings_open.php', 'Savings account', 'piggy-bank', 'savings_accounts.create', 'savings'], ['deposit_open.php', 'Fixed deposit', 'vault', 'fixed_deposits.create', 'fixed_deposits'], ['susu_open.php', 'Susu account', 'book-open', 'susu_accounts.create', 'susu'], ['loan_apply.php', 'Loan application', 'file-signature', 'loan_applications.create', 'loans'], ['group_apply.php', 'Group loan', 'people-group', 'loan_applications.create', 'loans'], ['payment_new.php', 'Payment', 'mobile-screen', 'payments.create', 'payments'], ['expense.php?new=1', 'Expense', 'file-invoice-dollar', 'expenses.create', 'expenses'], ['journal_new.php', 'Accounting entry', 'book-journal-whills', 'journals.create', 'accounting'], ['staff_member.php', 'Staff member', 'user-tie', 'staff.create']]
        : [['add_tenant.php', 'Institution', 'building-columns', 'platform_tenants.create'], ['announcements.php', 'Announcement', 'bullhorn', 'platform_announcements.create']];
    $parents = ['group.php' => 'groups.php', 'group_apply.php' => 'groups.php', 'group_loan.php' => 'groups.php', 'customer.php' => 'customers.php', 'customer_add.php' => 'customers.php', 'customer_import.php' => 'customers.php', 'savings_account.php' => 'savings_accounts.php', 'savings_open.php' => 'savings_accounts.php', 'statement.php' => 'savings_accounts.php', 'receipt.php' => 'savings_transactions.php', 'fixed_deposit.php' => 'fixed_deposits.php', 'deposit_open.php' => 'fixed_deposits.php', 'deposit_receipt.php' => 'fixed_deposits.php', 'deposit_certificate.php' => 'fixed_deposits.php', 'expense.php' => 'expenses.php', 'payment.php' => 'payments.php', 'payment_new.php' => 'payments.php', 'susu_account.php' => 'susu_accounts.php', 'susu_open.php' => 'susu_accounts.php', 'susu_statement.php' => 'susu_accounts.php', 'susu_receipt.php' => 'susu_accounts.php', 'collection_sheet.php' => 'routes.php', 'loan_apply.php' => 'loan_applications.php', 'loan_application.php' => 'loan_applications.php', 'loan.php' => 'loans.php', 'loan_receipt.php' => 'loans.php', 'loan_agreement.php' => 'loans.php', 'loan_statement.php' => 'loans.php', 'agent.php' => 'agents.php', 'agent_receipt.php' => can('agents.view') ? 'agents.php' : 'agent_desk.php', 'agent_statement.php' => can('agents.view') ? 'agents.php' : 'agent_desk.php', 'journal.php' => 'journals.php', 'journal_new.php' => 'journals.php', 'ledger.php' => 'chart_of_accounts.php', 'cash_transfer.php' => can('cash.transfer') || can('cash.approve') || can('reports_cash.view') ? 'vault.php' : 'till.php', 'cash_count.php' => 'vault.php', 'cash_case.php' => can('cash.transfer') || can('cash.approve') || can('reports_cash.view') ? 'vault.php' : 'till.php', 'bank_statement.php' => 'bank_accounts.php', 'bank_reconcile.php' => 'bank_accounts.php', 'staff_member.php' => 'staff.php', 'add_tenant.php' => 'tenants.php', 'tenant_profile.php' => 'tenants.php', 'invoice.php' => 'billing.php', 'support_view.php' => 'support_access.php'];
    $current = $parents[$here] ?? $here; $icon = static fn(string $n): string => '<i class="fa-solid fa-' . $n . '" aria-hidden="true"></i>';
    $allowed = static fn(array $m): bool => (!isset($m[4]) || in_array($m[4], $a['modules'], true)) && ($m[3] === null || array_filter((array) $m[3], 'can') !== []);
    // Requests of other people that wait in this person's branches. Someone who only asks sees no number.
    $wait = 0; if (KUDIX_IS_TENANT && can('approvals.approve') && (($s = $a['permissions']['approvals.view'] ?? 'own') !== 'own')) { $ids = $a['branch_ids'] ?: [0]; $wait = (int) q("SELECT COUNT(*) FROM approval_requests WHERE tenant_id = ? AND status = 'pending' AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) AND requested_by <> ?" . ($s === 'tenant' ? '' : ' AND branch_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')'), [$a['tenant_id'], $a['id'], ...($s === 'tenant' ? [] : $ids)])->fetchColumn(); }
    if (KUDIX_IS_TENANT && can('approvals.view')) { $wait += count(loans_to_decide((int) $a['tenant_id'])); }
    $count = $wait > 0 ? '<b class="k-badge">' . ($wait > 99 ? '99+' : $wait) . '<span class="visually-hidden"> waiting</span></b>' : '';
    $item = static fn(array $m, string $class): string => '<li><a class="' . $class . ($gf && $m[0] === 'take_deposit.php' ? ' k-star' : '') . ($m[0] === $current ? ' active" aria-current="page' : '') . '" href="' . $m[0] . '">' . $icon($m[2]) . '<span>' . e($m[1]) . '</span>' . ($m[0] === 'approvals.php' ? $count : '') . '</a></li>';
    $groups = []; $g = '';
    foreach ($menu as $m) { if ($m[0] === '') { $g = $m[1]; continue; } if (!$allowed($m)) { continue; } $groups[$g][] = $m; }
    $signs = ['Customers' => 'address-book', 'Guaranteed fund' => 'shield-halved', 'Savings' => 'piggy-bank', 'Cash' => 'cash-register', 'Susu' => 'coins', 'Loans' => 'hand-holding-dollar', 'Agents' => 'shop', 'Expenses' => 'file-invoice-dollar', 'Accounts' => 'scale-balanced', 'Accounting' => 'book', 'Reports' => 'chart-column', 'Closing' => 'calendar-check', 'Settings' => 'gear', 'Administration' => 'user-gear', 'Revenue' => 'sack-dollar', 'Support' => 'life-ring', 'More' => 'ellipsis'];
    $bar = '';
    foreach ($groups as $g => $items) {
        if ($g === '' || count($items) === 1) { foreach ($items as $m) { $bar .= $item($m, 'k-nav-link'); } continue; }
        $on = in_array($current, array_column($items, 0), true);
        $bar .= '<li class="dropdown"><button type="button" class="k-nav-link dropdown-toggle' . ($on ? ' active' : '') . '" data-bs-toggle="dropdown" data-bs-display="static" aria-expanded="false">' . $icon($signs[$g] ?? 'folder') . e($g) . ($on ? '<span class="visually-hidden"> (current section)</span>' : '') . (in_array('approvals.php', array_column($items, 0), true) ? $count : '') . '</button><ul class="dropdown-menu' . (count($items) > 10 ? ' k-menu-wide' : '') . '">' . implode('', array_map(static fn($m) => $item($m, 'dropdown-item'), $items)) . '</ul></li>';
    }
    $GLOBALS['kudixPages'] = array_filter(array_map(static fn($items) => array_filter($items, $allowed), $GLOBALS['kudixPages']));
    // Beside the live light: the business date. Under it: who is signed in, and the areas of an officer. Anyone without an area sees their role.
    $mine = KUDIX_IS_TENANT ? one("SELECT (SELECT GROUP_CONCAT(x.name ORDER BY x.name SEPARATOR ', ') FROM areas x WHERE x.tenant_id = u.tenant_id AND x.is_active = 1 AND u.id IN (x.cashier_user_id, x.agent_user_id)) AS areas, (SELECT GROUP_CONCAT(DISTINCT r.name ORDER BY r.name SEPARATOR ', ') FROM user_roles y JOIN roles r ON r.tenant_id = y.tenant_id AND r.id = y.role_id AND r.is_active = 1 WHERE y.tenant_id = u.tenant_id AND y.user_id = u.id) AS roles, (SELECT z.business_date FROM tenant_settings z WHERE z.tenant_id = u.tenant_id) AS day FROM users u WHERE u.tenant_id = ? AND u.id = ?", [$a['tenant_id'], $a['id']]) : null; $place = (string) ($mine['areas'] ?? $mine['roles'] ?? '');
    $gold = $gf && (can('savings_transactions.deposit') || can('loans.repay')) ? '<a class="k-new k-new-star d-lg-none" href="take_deposit.php">Deposit</a>' : '';
    $new = array_values(array_filter($new, $allowed)); $name = (string) $a['full_name']; $initials = initials($name); $org = KUDIX_PORTAL !== 'platform' ? $a['tenant_name'] : 'KUDIX platform';
    $seek = array_filter(KUDIX_IS_TENANT ? ['customers.view', 'savings_accounts.view', 'susu_accounts.view', 'loans.view', 'loan_applications.view', 'fixed_deposits.view', 'expenses.view', 'agents.view', 'journals.view', 'staff.view'] : ['platform_tenants.view', 'platform_billing.view', 'platform_tickets.view', 'platform_admins.view'], 'can') !== []; $hint = KUDIX_IS_TENANT ? 'Search customers, accounts, loans' : 'Search institutions, invoices, tickets';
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
    echo '<main id="content" class="k-content" data-left="' . (int) $a['seconds_left'] . '" data-idle="' . (int) $a['session_idle_minutes'] * 60 . '"' . ' data-who="' . substr(hash('sha256', KUDIX_PORTAL . ':' . $a['id']), 0, 12) . '" data-name="' . e($name) . '"' . ' data-mark="' . live_mark() . '">' . letterhead() . '<div class="k-title' . ($customer !== null ? ' is-person' : '') . '">' . ($customer !== null ? '<div class="k-title-who">' . customer_face(...$customer) . '<div>' : '') . '<h1>' . e($title) . '</h1>' . ($lead !== '' ? '<p class="k-lead">' . e($lead) . '</p>' : '') . ($customer !== null ? '</div></div>' : '') . '<div class="k-live k-noprint" data-now="' . time() . '" data-zone="' . e($GLOBALS['kudixTimezone'] ?? 'Africa/Accra') . '" title="This page is connected to the system."><p class="k-live-line"><span class="k-live-now">Live</span>' . (($mine['day'] ?? null) !== null ? '<span class="k-live-day">Business date ' . e((new DateTimeImmutable($mine['day']))->format(date_style())) . '</span>' : '') . '</p>' . ($mine !== null ? '<p>' . e($name) . '</p>' . ($place !== '' ? '<p class="k-live-place" title="' . e($place) . '">' . e($place) . '</p>' : '') : '') . '</div></div>';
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
    foreach ($options as $k => $v) { $o .= '<option value="' . e($k) . '"' . ((string) $k === (string) $value ? ' selected' : '') . '>' . e($v) . '</option>'; }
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
function agent_filter(string $scope): array { return $scope === 'own' ? ['g.user_id = ?', [(int) $GLOBALS['kudixAccount']['id']]] : branch_filter($scope, 'g.branch_id'); }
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
//  * Lock order: business day, till or vault or collector's cash, agent wallet, susu account, savings accounts and then loans by ascending ID, number series.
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
    'loan.payout_by_applicant' => ['Loan payout', 'The officer who applied may pay out the loan', 'yesno', '0', 'Only after someone else has approved it. When this is off, another officer or the accountant pays it out.'],
    'calendar.holidays' => ['Public holidays', 'Public holidays', 'dates', '', 'One date on each line, as 2027-03-06. New loan schedules avoid these days when the loan product moves instalments off weekends.'],
    'cash.case_stop' => ['Cash control', 'Stop a till while an unresolved difference is above', 'money', '', 'The officer can then take or pay no cash until management has decided about the difference. Leave it empty and no till is ever stopped.'],
    'cash.vault_count' => ['Cash control', 'Every vault must be counted before the day closes', 'yesno', '0', 'By note and coin, under Vault, on each business day. A vault that holds nothing needs no count.'],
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
    $ref = tenant_number($t, 'cash_banking', 'HI-'); $j = post_journal($t, ['branch' => (int) $cash['branch_id'], 'date' => $day['business_date'], 'currency' => $cash['currency'], 'source' => 'cash', 'reference' => $ref, 'description' => $v['name'] . ' to ' . $cash['name'] . ', ' . $c['source_reference'] . ' is taken back'], [[(int) $cash['branch_id'], (int) $cash['gl_account_id'], $n, null, 'cash_account', (int) $cash['id']], [(int) $v['branch_id'], (int) $v['gl_account_id'], '-' . $n, null, 'cash_account', (int) $v['id']]]);
    $o = ['journal' => $j, 'date' => $day['business_date'], 'type' => 'transfer', 'source' => 'cashier_banking', 'reference' => $ref, 'notes' => $c['source_reference'] . ' was taken back', 'through' => true]; move_cash($t, $v, null, 'out', $n, $o); move_cash($t, $cash, $s, 'in', $n, $o);
    // The confirmed cash of the officer goes down by the same amount.
    if ($user > 0) { $part = static fn(string $k): string => $k === $kind ? '-' . $n : '0'; q("INSERT INTO cashier_bankings (tenant_id, branch_id, user_id, business_date, currency, amount, gf_amount, loan_amount, fee_amount, note, reference, cash_account_id, status, journal_entry_id, decided_by, decided_at, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?, 'received', ?,?, UTC_TIMESTAMP(), ?)", [$t, $cash['branch_id'], $user, $day['business_date'], $cash['currency'], '-' . $n, $part('gf'), $part('loan'), $part('fee'), $c['source_reference'] . ' was taken back, so its cash left the vault again', $ref, $cash['id'], $j, $me, $me]); }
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
// KUDIX:BLOCK SAVINGS START
// Savings rules: products, limits, fees, signing rules, receipts, reversals and closing.
//
//  * Interest rates are percent a year. Accrued interest keeps ten decimals and is rounded only when paid.
//  * Product limits and the minimum balance can never be passed, even with approval.
//  * A frozen account moves no money. A dormant account accepts deposits but pays nothing out until reactivated.
//  * One receipt is one journal. Its fee, and both sides of a transfer, share the receipt's reference and are
//    reversed together.

const SAVINGS_TYPES = ['deposit' => 'Deposit', 'withdrawal' => 'Withdrawal', 'transfer_in' => 'Transfer in', 'transfer_out' => 'Transfer out', 'fee' => 'Fee', 'interest' => 'Interest', 'loan_disbursement' => 'Loan paid out', 'loan_repayment' => 'Loan repayment', 'susu_payout' => 'Susu payout', 'fixed_deposit' => 'Fixed deposit', 'adjustment' => 'Adjustment'];
const FEE_EVENTS = ['withdrawal' => 'Each withdrawal', 'transfer' => 'Each transfer out', 'monthly' => 'Every month end', 'closing' => 'When the account closes', 'manual' => 'Only when staff charge it'];
const SIGNING_RULES = ['single' => 'Account holder', 'any' => 'Any one signatory', 'minimum' => 'A minimum number of signatories', 'all' => 'All signatories'];

/** Adds a check digit, so that a mistyped account number is noticed. */
function check_digit(string $digits): string
{
    $sum = 0;
    foreach (str_split(strrev($digits)) as $i => $d) { $n = (int) $d * ($i % 2 === 0 ? 2 : 1); $sum += $n > 9 ? $n - 9 : $n; }
    return $digits . (10 - $sum % 10) % 10;
}
/** Locks accounts in a fixed order and adds each one's product and customer. */
function lock_accounts(int $t, array $ids): array
{
    $ids = array_unique(array_map('intval', $ids)); sort($ids); $r = [];
    foreach ($ids as $id) { $a = one('SELECT * FROM savings_accounts WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($a !== null, 'That account was not found.'); $r[$id] = $a; }
    foreach ($r as &$a) { $a['product'] = one('SELECT * FROM savings_products WHERE tenant_id = ? AND id = ?', [$t, $a['savings_product_id']]); $a['customer'] = one('SELECT * FROM customers WHERE tenant_id = ? AND id = ?', [$t, $a['customer_id']]); }
    return $r;
}
/** What the customer may take out: the balance less held amounts and the product's minimum balance. */
function available(array $a): string { $v = bcsub(bcsub($a['ledger_balance'], $a['hold_amount'], 4), $a['product']['min_balance'] ?? $a['min_balance'], 4); return bccomp($v, '0', 4) < 0 ? '0.0000' : $v; }
/** True for a customer's guaranteed fund. $a is an account with its product, or with the column is_guarantee_fund. */
function is_gf(array $a): bool { return !empty($a['product']['is_guarantee_fund'] ?? $a['is_guarantee_fund'] ?? 0); }
/** Why the guaranteed fund of a customer cannot be paid back now: a loan that still has to be paid, or null. For a group, a loan that a member has through the group counts too. */
function gf_loan_left(int $t, int $customer): ?string
{
    foreach (q("SELECT l.loan_number, l.status, l.customer_id, c.display_name, (SELECT COALESCE(SUM(w.amount),0) FROM loan_write_offs w WHERE w.tenant_id = l.tenant_id AND w.loan_id = l.id AND w.status = 'posted') - (SELECT COALESCE(SUM(r.amount),0) FROM loan_repayments r WHERE r.tenant_id = l.tenant_id AND r.loan_id = l.id AND r.repayment_type = 'recovery' AND r.status = 'posted' AND r.reversal_of_id IS NULL) AS lost FROM loans l JOIN customers c ON c.tenant_id = l.tenant_id AND c.id = l.customer_id WHERE l.tenant_id = ? AND l.status IN ('pending_disbursement','active','in_arrears','written_off') AND (l.customer_id = ? OR l.loan_application_id IN (SELECT a.id FROM loan_applications a JOIN group_loans g ON g.tenant_id = a.tenant_id AND g.id = a.group_loan_id WHERE a.tenant_id = l.tenant_id AND g.customer_id = ?)) ORDER BY l.id", [$t, $customer, $customer]) as $l) {
        if ($l['status'] === 'written_off' && bccomp((string) $l['lost'], '0', 4) <= 0) { continue; } $who = (int) $l['customer_id'] === $customer ? 'This customer' : $l['display_name'];
        return $who . ' has loan ' . $l['loan_number'] . ($l['status'] === 'pending_disbursement' ? ', which waits to be paid out' : ', which is not fully paid') . '. The guaranteed fund is paid back only when there is no loan to pay.';
    } return null;
}
/** Current fees of a product for an event, with the amount due. Zero amounts are left out. */
function fees_due(int $t, int $product, string $event, string $date, string $amount, int $decimals): array
{
    $r = [];
    foreach (q("SELECT * FROM fee_definitions WHERE tenant_id = ? AND savings_product_id = ? AND event_code = ? AND is_active = 1 AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) ORDER BY id", [$t, $product, $event, $date, $date]) as $f) {
        $v = $f['calculation'] === 'fixed' ? $f['amount'] : bcdiv(bcmul($amount, (string) $f['rate'], 12), '100', 12);
        if ($f['min_amount'] !== null && bccomp($v, $f['min_amount'], 12) < 0) { $v = $f['min_amount']; } if ($f['max_amount'] !== null && bccomp($v, $f['max_amount'], 12) > 0) { $v = $f['max_amount']; }
        $v = money_round($v, $decimals); if (bccomp($v, '0', 4) > 0) { $r[] = ['id' => (int) $f['id'], 'name' => $f['name'], 'amount' => $v, 'gl' => $f['income_gl_account_id']]; }
    }
    return $r;
}
/** An approved request to close the account that has not been paid out yet. */
function closing_request(int $t, int $account): ?array { return one("SELECT * FROM approval_requests WHERE tenant_id = ? AND action_code = 'savings.close' AND subject_type = 'savings_account' AND subject_id = ? AND status = 'approved' LIMIT 1", [$t, $account]); }

function check_paying_in(int $t, array $a, string $amount): void
{
    $p = $a['product']; $c = $a['currency'];
    need(in_array($a['status'], ['active', 'dormant'], true), 'Account ' . $a['account_number'] . ' is ' . $a['status'] . ' and cannot receive money.'); need($a['customer']['status'] === 'active' || (is_gf($a) && $a['customer']['status'] === 'pending'), 'This customer is not active.');
    need(closing_request($t, (int) $a['id']) === null, 'Account ' . $a['account_number'] . ' is being closed.');
    need($p['min_deposit'] === null || bccomp($amount, $p['min_deposit'], 4) >= 0, 'The smallest deposit for this product is ' . money($p['min_deposit'], $c) . '.'); need($p['max_deposit'] === null || bccomp($amount, $p['max_deposit'], 4) <= 0, 'The largest deposit for this product is ' . money($p['max_deposit'], $c) . '.');
    if (bccomp($p['min_opening_balance'], $amount, 4) > 0 && one("SELECT id FROM savings_transactions WHERE tenant_id = ? AND savings_account_id = ? AND status = 'posted' AND reversal_of_id IS NULL AND direction = 'credit' LIMIT 1", [$t, $a['id']]) === null) { throw new DomainException('The first deposit must be at least ' . money($p['min_opening_balance'], $c) . '.'); }
}
function check_paying_out(int $t, array $a, string $amount, string $date): void
{
    $p = $a['product']; $c = $a['currency']; $rules = json_decode((string) $p['closure_rules'], true) ?: [];
    need($a['status'] !== 'dormant', 'Account ' . $a['account_number'] . ' is dormant. Reactivate it before paying out.'); need($a['status'] === 'active', 'Account ' . $a['account_number'] . ' is ' . $a['status'] . ' and cannot pay out.'); need($a['customer']['status'] === 'active', 'This customer is not active.');
    need(closing_request($t, (int) $a['id']) === null, 'Account ' . $a['account_number'] . ' is being closed. Pay out the closing balance instead.');
    need(empty($rules['locked_until_target']) || ($a['target_date'] !== null && $a['target_date'] <= $date), 'This account pays out only from ' . ($a['target_date'] === null ? 'its target date' : show_date($a['target_date'])) . '.');
    need($p['min_withdrawal'] === null || bccomp($amount, $p['min_withdrawal'], 4) >= 0, 'The smallest withdrawal for this product is ' . money($p['min_withdrawal'], $c) . '.'); need($p['max_withdrawal'] === null || bccomp($amount, $p['max_withdrawal'], 4) <= 0, 'The largest withdrawal for this product is ' . money($p['max_withdrawal'], $c) . '.');
    if ($p['daily_withdrawal_limit'] !== null) {
        $used = (string) q("SELECT COALESCE(SUM(amount),0) FROM savings_transactions WHERE tenant_id = ? AND savings_account_id = ? AND txn_date = ? AND status = 'posted' AND reversal_of_id IS NULL AND txn_type IN ('withdrawal','transfer_out')", [$t, $a['id'], $date])->fetchColumn();
        need(bccomp(bcadd($used, $amount, 4), $p['daily_withdrawal_limit'], 4) <= 0, 'This product allows ' . money($p['daily_withdrawal_limit'], $c) . ' a day. ' . money($used, $c) . ' has been taken today.');
    }
}
/** Checks who signed. Returns their names for the record. */
function check_signers(int $t, array $a, array $sent): string
{
    if ($a['signing_rule'] === 'single') { return ''; }
    $all = q("SELECT s.customer_id, s.is_mandatory, c.display_name FROM savings_account_signatories s JOIN customers c ON c.tenant_id = s.tenant_id AND c.id = s.customer_id WHERE s.tenant_id = ? AND s.savings_account_id = ? AND s.status = 'active' ORDER BY c.display_name", [$t, $a['id']])->fetchAll();
    $sent = array_map('intval', $sent); $names = [];
    foreach ($all as $s) { $in = in_array((int) $s['customer_id'], $sent, true); need($in || !$s['is_mandatory'], $s['display_name'] . ' must sign.'); if ($in) { $names[] = $s['display_name']; } }
    $min = ['any' => 1, 'all' => count($all), 'minimum' => (int) $a['min_signatories']][$a['signing_rule']];
    need($all !== [] && count($names) >= max(1, $min), 'This account needs ' . ($a['signing_rule'] === 'all' ? 'every signatory' : ($min === 1 ? 'one signatory' : $min . ' signatories')) . '. Tick each person who signed.');
    return 'Signed by ' . implode(', ', $names);
}

/**
 * Posts one receipt and returns its reference.
 * $legs: [account ID, type, 'credit' or 'debit', amount, fee or null]. $till: [cash account, session, 'in' or 'out', amount] or null.
 * $o: prefix, branch, notes, maker, approver, channel, interest_from, interest_to, date, lines (extra journal lines), gf (an approved payment of a loan from its guaranteed fund).
 */
function post_receipt(int $t, array $day, array &$accounts, array $legs, ?array $till, array $o): string
{
    $legs = array_values(array_filter($legs, static fn($l) => bccomp($l[3], '0', 4) > 0)); need($legs !== [], 'There is nothing to post.');
    $date = $o['date'] ?? $day['business_date']; $ref = tenant_number($t, 'receipt_' . strtolower($o['prefix']), $o['prefix'] . '-'); $lines = []; $me = $GLOBALS['kudixAccount']['id'] ?? null;
    foreach ($legs as [$id, $type, $side, $amount, $fee]) {
        $a = $accounts[$id]; need($side === 'credit' || !is_gf($a) || ($type === 'withdrawal' && ($o['approver'] ?? null) !== null) || ($type === 'loan_repayment' && !empty($o['gf'])) || ($type === 'transfer_out' && !empty($o['correction'])), 'Money leaves a guaranteed fund only after approval: to the customer in cash, or to their loan.');
        $b = (int) $a['branch_id']; $p = (int) $a['savings_product_id']; $signed = $side === 'debit' ? $amount : '-' . $amount;
        $lines[] = [$b, gl_account($t, 'savings.control', $date, $b, $p), $signed, (int) $a['customer_id'], 'savings_account', $id];
        if ($type === 'fee') { $lines[] = [$b, (int) ($fee['gl'] ?? gl_account($t, 'savings.fee_income', $date, $b, $p)), bcmul($signed, '-1', 4), (int) $a['customer_id'], 'savings_fee', $id]; }
        if ($type === 'interest') { $lines[] = [$b, gl_account($t, 'savings.interest_payable', $date, $b, $p), bcmul($signed, '-1', 4), (int) $a['customer_id'], 'savings_interest', $id]; }
    }
    foreach ($o['lines'] ?? [] as $l) { $lines[] = $l; }
    $first = $accounts[$legs[0][0]]; $main = $legs[array_key_last($legs)];
    foreach ($legs as $l) { if (in_array($l[1], ['deposit', 'withdrawal', 'transfer_out'], true)) { $main = $l; } }
    if ($till !== null) { $lines[] = [(int) $till[0]['branch_id'], (int) $till[0]['gl_account_id'], $till[2] === 'in' ? $till[3] : '-' . $till[3], (int) $first['customer_id'], 'cash_account', (int) $till[0]['id']]; }
    $journal = post_journal($t, ['branch' => $o['branch'], 'date' => $date, 'currency' => $day['currency'], 'source' => 'savings', 'reference' => $ref, 'description' => SAVINGS_TYPES[$main[1]] . ' ' . $accounts[$main[0]]['account_number'] . ' ' . $accounts[$main[0]]['account_name']], $lines);
    if ($till !== null) { move_cash($t, $till[0], $till[1], $till[2], $till[3], ['journal' => $journal, 'date' => $date, 'type' => $till[2] === 'in' ? 'deposit' : 'withdrawal', 'source' => 'savings', 'reference' => $ref, 'customer' => (int) $first['customer_id'], 'notes' => $o['notes'] ?? null, 'maker' => $o['maker'] ?? $me, 'approver' => $o['approver'] ?? null]); }
    $n = 0; $moved = [];
    foreach ($legs as [$id, $type, $side, $amount, $fee]) {
        $a = &$accounts[$id]; $a['ledger_balance'] = $side === 'credit' ? bcadd($a['ledger_balance'], $amount, 4) : bcsub($a['ledger_balance'], $amount, 4); need(bccomp($a['ledger_balance'], '0', 4) >= 0, 'There is not enough money in account ' . $a['account_number'] . '.');
        $other = null; if ($type === 'transfer_in' || $type === 'transfer_out') { foreach ($legs as $l) { if ($l[0] !== $id && in_array($l[1], ['transfer_in', 'transfer_out'], true)) { $other = $l[0]; } } }
        q("INSERT INTO savings_transactions (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, created_by, approved_by, approved_at, posted_by, notes, savings_account_id, direction, txn_type, balance_after, transfer_group, counterparty_account_id, teller_session_id, fee_definition_id, interest_from, interest_to) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [$t, $o['branch'], ++$n === 1 ? $ref : "$ref-$n", $date, $a['currency'], $amount, $o['channel'] ?? 'branch', $journal, $o['maker'] ?? $me, $o['approver'] ?? null, isset($o['approver']) ? gmdate('Y-m-d H:i:s') : null, $me, ($type === 'fee' ? ($fee['name'] ?? null) : null) ?? ($o['notes'] ?? null), $id, $side, $type, $a['ledger_balance'], $ref, $other, $till[1]['id'] ?? null, $fee['id'] ?? null, $type === 'interest' ? ($o['interest_from'] ?? null) : null, $type === 'interest' ? ($o['interest_to'] ?? null) : null]);
        $active = in_array($type, ['deposit', 'withdrawal', 'transfer_in', 'transfer_out', 'susu_payout', 'loan_disbursement', 'loan_repayment', 'fixed_deposit'], true);
        q('UPDATE savings_accounts SET ledger_balance = ?' . ($type === 'interest' ? ', accrued_interest = accrued_interest - ' . bcadd($amount, '0', 4) : '') . ($active ? ', last_transaction_on = ?' : '') . ' WHERE tenant_id = ? AND id = ?', [$a['ledger_balance'], ...($active ? [$date] : []), $t, $id]);
        if ($type === 'deposit' || $type === 'transfer_in') { $moved[$id] = true; }
        unset($a);
    }
    foreach (array_keys($moved) as $id) { refresh_schedule($t, $id); }
    foreach ($legs as [$id, $type, , $amount]) { $event = ['deposit' => 'savings.deposit', 'withdrawal' => 'savings.withdrawal', 'transfer_in' => 'savings.transfer', 'transfer_out' => 'savings.transfer', 'fee' => $main[1] === 'fee' ? 'savings.charge' : null, 'interest' => ($o['prefix'] ?? '') === 'IN' ? 'savings.interest' : null][$type] ?? null; if ($event !== null) { $a = $accounts[$id]; tell_customer($t, $event, (int) $a['customer_id'], ['amount' => money($amount, $a['currency']), 'account' => $a['account_number'], 'balance' => money($a['ledger_balance'], $a['currency']), 'receipt' => $ref], "$ref:$id"); } }
    audit('savings.' . $main[1], 'success', ['branch_id' => $o['branch'], 'target_type' => 'savings_receipt', 'target_id' => $ref, 'after' => ['account' => $accounts[$main[0]]['account_number'], 'amount' => $main[3], 'journal' => $journal]]);
    return $ref;
}
/** Deposit, withdrawal or transfer after every rule has been checked. $r: kind, from, to, amount, notes, signers. */
function post_movement(int $t, array $day, array $r, ?array $till, int $branch, ?int $maker = null, ?int $request = null): string
{
    $out = $r['from'] ?? null; $in = $r['to'] ?? null; $accounts = lock_accounts($t, array_filter([$out, $in])); $amount = $r['amount']; $notes = [trim((string) ($r['notes'] ?? ''))]; $legs = []; $date = $day['business_date'];
    need($out !== $in, 'Choose two different accounts.'); branch_limit($t, $branch, $r['kind'], $amount, $day['currency']);
    foreach ($accounts as $a) { need($day['allow_interbranch'] || (int) $a['branch_id'] === $branch, 'Your institution allows transactions only at the account\'s own branch.'); foreach (array_filter([$maker, (int) $GLOBALS['kudixAccount']['id']]) as $who) { need(!is_own_customer($t, $who, (int) $a['customer_id']), 'Staff cannot handle transactions on their own account. Ask a colleague.'); } }
    if ($out !== null) {
        $a = $accounts[$out]; need(!is_gf($a) || $r['kind'] === 'withdrawal', 'A guaranteed fund cannot be transferred.'); need(!is_gf($a) || $request !== null, 'Taking money out of a guaranteed fund needs approval first.'); if (is_gf($a)) { $owes = gf_loan_left($t, (int) $a['customer_id']); need($owes === null, (string) $owes); } check_paying_out($t, $a, $amount, $date); $notes[] = check_signers($t, $a, $r['signers'] ?? []);
        $legs[] = [$out, $r['kind'] === 'transfer' ? 'transfer_out' : 'withdrawal', 'debit', $amount, null]; $total = $amount;
        foreach (fees_due($t, (int) $a['savings_product_id'], $r['kind'], $date, $amount, (int) $day['currency_decimals']) as $f) { $legs[] = [$out, 'fee', 'debit', $f['amount'], $f]; $total = bcadd($total, $f['amount'], 4); }
        need(bccomp(available($a), $total, 4) >= 0, (is_gf($a) ? 'The part of the guaranteed fund that is not held for a loan is ' : 'The available balance is ') . money(available($a), $a['currency']) . (bccomp($total, $amount, 4) > 0 ? '. This needs ' . money($total, $a['currency']) . ', including fees.' : '.'));
    }
    if ($in !== null) { check_paying_in($t, $accounts[$in], $amount); $legs[] = [$in, $r['kind'] === 'transfer' ? 'transfer_in' : 'deposit', 'credit', $amount, null]; }
    if ($request !== null) { request_done($t, $request); }
    return post_receipt($t, $day, $accounts, $legs, $r['kind'] === 'transfer' ? null : [$till['cash'], $till['session'], $r['kind'] === 'deposit' ? 'in' : 'out', $amount], ['prefix' => ['deposit' => 'DP', 'withdrawal' => 'WD', 'transfer' => 'TR'][$r['kind']], 'branch' => $branch, 'notes' => mb_substr(implode('. ', array_filter($notes)), 0, 500) ?: null, 'maker' => $maker, 'approver' => $request === null ? null : approver_of($t, $request)]);
}
/** Reverses a whole receipt: every savings line, its fee and its cash. $whole is set only when a susu or loan receipt is reversed from its own page. */
function reverse_receipt(int $t, array $day, string $ref, string $reason, int $maker, ?int $approver, bool $whole = false): string
{
    need($whole || preg_match('/^(SP|LD|LR|LF|FO|FP|FB|FR|MP|MW)-/', $ref) !== 1, 'Reverse this from its own page: susu, loan, fixed deposit or payment.'); need(!str_starts_with($ref, 'CT-'), 'This money came from a transfer. The General Manager can transfer it again.');
    $find = static fn(): array => q('SELECT * FROM savings_transactions WHERE tenant_id = ? AND transfer_group = ? ORDER BY id', [$t, $ref])->fetchAll(); $rows = $find(); need($rows !== [], 'That receipt was not found.');
    $cashRow = one("SELECT * FROM cash_transactions WHERE tenant_id = ? AND source_type = 'savings' AND source_reference = ?", [$t, $ref]); $cash = null; $session = null;
    if ($cashRow !== null) { [$cash, $session] = cash_of_entry($t, $day, $cashRow, 'gf'); }
    $accounts = lock_accounts($t, array_column($rows, 'savings_account_id'));
    foreach ($find() as $r) {
        $a = $accounts[(int) $r['savings_account_id']]; need($r['status'] === 'posted' && $r['reversal_of_id'] === null, 'This receipt has already been reversed.'); need(one("SELECT id FROM fund_transfers WHERE tenant_id = ? AND source_type = 'gf' AND source_id = ? LIMIT 1", [$t, $r['id']]) === null, 'The money of this entry was moved to another account by a transfer.'); need(in_array($r['txn_type'], ['deposit', 'withdrawal', 'transfer_in', 'transfer_out', 'fee', 'susu_payout', 'loan_disbursement', 'loan_repayment', 'fixed_deposit'], true), 'Interest cannot be reversed here.');
        need(!in_array($a['status'], ['closed', 'frozen'], true), 'Account ' . $a['account_number'] . ' is ' . $a['status'] . '.'); need(!is_own_customer($t, (int) $GLOBALS['kudixAccount']['id'], (int) $a['customer_id']), 'Staff cannot handle transactions on their own account. Ask a colleague.');
        need($r['direction'] === 'debit' || bccomp(bcsub($a['ledger_balance'], $a['hold_amount'], 4), $r['amount'], 4) >= 0, 'Account ' . $a['account_number'] . ' no longer has enough money to reverse this. ' . (bccomp($a['hold_amount'], '0', 4) > 0 && bccomp($a['ledger_balance'], $r['amount'], 4) >= 0 ? 'Part of it is held as guarantee for a loan.' : 'Reverse the later activity first.'));
    }
    $new = tenant_number($t, 'receipt_rv', 'RV-'); $journal = reverse_journal($t, (int) $rows[0]['journal_entry_id'], $day['business_date'], $new, $reason); $me = $GLOBALS['kudixAccount']['id'];
    if ($cashRow !== null) { move_cash($t, $cash, $session, $cashRow['direction'] === 'in' ? 'out' : 'in', $cashRow['amount'], ['journal' => $journal, 'date' => $day['business_date'], 'type' => $cashRow['txn_type'], 'source' => 'savings', 'reference' => $new, 'customer' => $cashRow['customer_id'], 'maker' => $maker, 'approver' => $approver, 'reversal_of' => (int) $cashRow['id'], 'reason' => $reason]); }
    foreach ($rows as $n => $r) {
        $id = (int) $r['savings_account_id']; $back = $r['direction'] === 'debit'; $accounts[$id]['ledger_balance'] = $back ? bcadd($accounts[$id]['ledger_balance'], $r['amount'], 4) : bcsub($accounts[$id]['ledger_balance'], $r['amount'], 4);
        q("INSERT INTO savings_transactions (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, savings_account_id, direction, txn_type, balance_after, transfer_group, counterparty_account_id, teller_session_id, fee_definition_id) VALUES (?,?,?,?,?,?, 'posted', 'branch', ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [$t, $r['branch_id'], $n === 0 ? $new : $new . '-' . ($n + 1), $day['business_date'], $r['currency'], $r['amount'], $journal, $r['id'], $reason, $maker, $approver, $approver === null ? null : gmdate('Y-m-d H:i:s'), $me, 'Reversal of ' . $r['reference'], $id, $back ? 'credit' : 'debit', $r['txn_type'], $accounts[$id]['ledger_balance'], $new, $r['counterparty_account_id'], $session['id'] ?? null, $r['fee_definition_id']]);
        q("UPDATE savings_transactions SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $r['id']]); q('UPDATE savings_accounts SET ledger_balance = ? WHERE tenant_id = ? AND id = ?', [$accounts[$id]['ledger_balance'], $t, $id]);
    }
    foreach (array_keys($accounts) as $id) { refresh_schedule($t, $id); }
    if (!$whole || !empty($GLOBALS['paymentReversal'])) { $who = []; foreach ($rows as $r) { $a = $accounts[(int) $r['savings_account_id']]; $who[$a['customer_id']] ??= [$a['customer_id'], money($r['amount'], $r['currency']), $a['account_number']]; } tell_cancelled($t, $ref, $new, $who); }
    audit('savings.reversed', 'success', ['branch_id' => $rows[0]['branch_id'], 'target_type' => 'savings_receipt', 'target_id' => $ref, 'reason' => $reason, 'after' => ['reversal' => $new, 'journal' => $journal]]);
    return $new;
}
function savings_event(int $t, int $account, string $type, ?string $old, ?string $new, string $reason, ?int $request = null): void { q('INSERT INTO savings_account_events (tenant_id, savings_account_id, event_type, old_status, new_status, reason, performed_by, approval_request_id) VALUES (?,?,?,?,?,?,?,?)', [$t, $account, $type, $old, $new, mb_substr($reason, 0, 500), $GLOBALS['kudixAccount']['id'] ?? null, $request]); }
/** What a customer receives on closing: balance and earned interest, less closing fees. */
function closing_figures(int $t, array $day, array $a): array
{
    $interest = money_round($a['accrued_interest'], (int) $day['currency_decimals']); if (bccomp($interest, '0', 4) < 0) { $interest = '0.0000'; }
    $left = bcadd($a['ledger_balance'], $interest, 4); $fees = [];
    foreach (fees_due($t, (int) $a['savings_product_id'], 'closing', $day['business_date'], $a['ledger_balance'], (int) $day['currency_decimals']) as $f) { if (bccomp($f['amount'], $left, 4) > 0) { $f['amount'] = $left; } if (bccomp($f['amount'], '0', 4) > 0) { $fees[] = $f; $left = bcsub($left, $f['amount'], 4); } }
    return ['interest' => $interest, 'fees' => $fees, 'payout' => $left];
}
/** Pays out and closes an account under an approved request. Returns the receipt reference, or '' when nothing was due. */
function close_account(int $t, array $day, array $request, ?array $till, int $branch): string
{
    $p = json_decode($request['payload'], true); $id = (int) $request['subject_id']; $to = $p['payout'] === 'transfer' ? (int) $p['to'] : null; $accounts = lock_accounts($t, array_filter([$id, $to])); $a = $accounts[$id]; need(!is_gf($a), 'A guaranteed fund account closes together with the customer.');
    need(in_array($a['status'], ['active', 'dormant'], true), 'This account is ' . $a['status'] . '.'); need($day['allow_interbranch'] || (int) $a['branch_id'] === $branch, 'Your institution allows transactions only at the account\'s own branch.'); need(bccomp($a['hold_amount'], '0', 4) === 0, 'Release the amounts held on this account first.'); need(!is_own_customer($t, (int) $GLOBALS['kudixAccount']['id'], (int) $a['customer_id']), 'Staff cannot handle transactions on their own account. Ask a colleague.');
    $f = closing_figures($t, $day, $a); $legs = [[$id, 'interest', 'credit', $f['interest'], null]]; foreach ($f['fees'] as $x) { $legs[] = [$id, 'fee', 'debit', $x['amount'], $x]; }
    $pays = bccomp($f['payout'], '0', 4) > 0; request_done($t, (int) $request['id']);
    if ($pays && $to !== null) { need($accounts[$to]['status'] === 'active' && $accounts[$to]['customer']['status'] === 'active', 'The receiving account is not active.'); $legs[] = [$id, 'transfer_out', 'debit', $f['payout'], null]; $legs[] = [$to, 'transfer_in', 'credit', $f['payout'], null]; }
    if ($pays && $to === null) { need($till !== null, 'This balance is paid out in cash at the counter.'); $legs[] = [$id, 'withdrawal', 'debit', $f['payout'], null]; }
    $ref = array_filter($legs, static fn($l) => bccomp($l[3], '0', 4) > 0) === [] ? '' : post_receipt($t, $day, $accounts, $legs, $pays && $to === null ? [$till['cash'], $till['session'], 'out', $f['payout']] : null, ['prefix' => 'CL', 'branch' => $branch, 'notes' => 'Account closed', 'maker' => (int) $request['requested_by'], 'approver' => approver_of($t, (int) $request['id']), 'interest_to' => $day['business_date']]);
    q("UPDATE savings_accounts SET status = 'closed', closed_on = ? WHERE tenant_id = ? AND id = ?", [$day['business_date'], $t, $id]); savings_event($t, $id, 'closed', $a['status'], 'closed', (string) $p['reason'], (int) $request['id']);
    audit('savings_account.closed', 'success', ['branch_id' => $a['branch_id'], 'target_type' => 'savings_account', 'target_id' => $id, 'reason' => $p['reason'], 'after' => ['payout' => $f['payout'], 'receipt' => $ref]]);
    tell_customer($t, 'savings.closed', (int) $a['customer_id'], ['account' => $a['account_number']], $id . ':' . $day['business_date']);
    return $ref;
}
/** Spreads what was paid in since the plan began over its dates, oldest first. Safe to repeat. */
function refresh_schedule(int $t, int $account): void
{
    $rows = q('SELECT * FROM savings_schedules WHERE tenant_id = ? AND savings_account_id = ? ORDER BY due_date', [$t, $account])->fetchAll(); if ($rows === []) { return; }
    $left = (string) q("SELECT COALESCE(SUM(amount),0) FROM savings_transactions WHERE tenant_id = ? AND savings_account_id = ? AND txn_type IN ('deposit','transfer_in') AND status = 'posted' AND reversal_of_id IS NULL AND created_at >= ?", [$t, $account, min(array_column($rows, 'created_at'))])->fetchColumn();
    $today = (string) q('SELECT business_date FROM tenant_settings WHERE tenant_id = ?', [$t])->fetchColumn();
    foreach ($rows as $r) {
        if ($r['status'] === 'waived') { continue; }
        $got = bccomp($left, $r['expected_amount'], 4) >= 0 ? $r['expected_amount'] : $left; $left = bcsub($left, $got, 4);
        $status = bccomp($got, $r['expected_amount'], 4) === 0 ? 'paid' : ($r['due_date'] < $today ? 'missed' : (bccomp($got, '0', 4) > 0 ? 'part_paid' : 'due'));
        if ($status !== $r['status'] || bccomp($got, $r['received_amount'], 4) !== 0) { q('UPDATE savings_schedules SET received_amount = ?, status = ? WHERE tenant_id = ? AND id = ?', [$got, $status, $t, $r['id']]); }
    }
}
// KUDIX:BLOCK SAVINGS END

// KUDIX:BLOCK SUSU START
// Susu rules: cycles, contributions, commission, payouts, collectors' cash and their reversals.
//
//  * A cycle is a fixed number of contributions. Collectors record whole contributions, and the oldest unpaid one is filled first.
//  * Collected cash belongs to the collector's own cash account until a teller receives it.
//  * Commission is taken once in each cycle, and never exceeds what the customer has paid in.
//  * A payout always pays the whole balance. The next cycle starts from zero.
//  * Lock order: business day, collector's cash or till, susu account, savings accounts, number series.

const SUSU_FREQUENCY = ['daily' => 'Every day', 'weekly' => 'Every week', 'monthly' => 'Every month'];
const SUSU_COMMISSION = ['one_contribution' => 'One contribution', 'percentage' => 'A percentage of what was paid in', 'fixed' => 'A fixed amount'];
const SUSU_TIMING = ['cycle_end' => 'At the payout', 'first_contribution' => 'From the first contribution'];
const SUSU_PROOF = ['card' => 'Signed or stamped the susu card', 'thumbprint' => 'Thumbprint on the susu card', 'receipt' => 'Given a receipt', 'phone' => 'Confirmed by phone'];
const WEEK_DAYS = ['mon' => 'Monday', 'tue' => 'Tuesday', 'wed' => 'Wednesday', 'thu' => 'Thursday', 'fri' => 'Friday', 'sat' => 'Saturday', 'sun' => 'Sunday'];

/** SQL condition for routes (r) inside a person's scope. */
function route_filter(string $scope): array { return $scope === 'own' ? ['r.id IN (SELECT z.route_id FROM collector_assignments z WHERE z.tenant_id = r.tenant_id AND z.collector_user_id = ? AND z.assigned_to IS NULL)', [(int) $GLOBALS['kudixAccount']['id']]] : branch_filter($scope, 'r.branch_id'); }
/** Days a route is visited. An empty list means every day. */
function route_days(?string $days): array { return array_values(array_intersect(array_keys(WEEK_DAYS), explode(',', (string) $days))) ?: array_keys(WEEK_DAYS); }
function show_days(?string $days): string { $d = route_days($days); return count($d) === 7 ? 'Every day' : implode(', ', array_map(static fn($x) => substr(WEEK_DAYS[$x], 0, 3), $d)); }
/** The current collector of a route, with their cash account, or null. */
function route_collector(int $t, int $route): ?array { return one('SELECT z.*, u.full_name, u.status AS staff_status, c.balance, c.max_balance FROM collector_assignments z JOIN users u ON u.tenant_id = z.tenant_id AND u.id = z.collector_user_id JOIN cash_accounts c ON c.tenant_id = z.tenant_id AND c.id = z.cash_account_id WHERE z.tenant_id = ? AND z.route_id = ? AND z.assigned_to IS NULL ORDER BY z.id DESC LIMIT 1', [$t, $route]); }
/** Cash that a collector has offered to a teller and that nobody has received yet. */
function waiting_remittance(int $t, int $cash): ?array { return one("SELECT * FROM collector_remittances WHERE tenant_id = ? AND from_cash_account_id = ? AND status IN ('initiated','pending_approval','approved') ORDER BY id DESC LIMIT 1", [$t, $cash]); }
/** Locks a susu account and adds its product and customer. */
function lock_susu(int $t, int $id): array
{
    $a = one('SELECT * FROM susu_accounts WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($a !== null, 'That susu account was not found.');
    $a['product'] = one('SELECT * FROM susu_products WHERE tenant_id = ? AND id = ?', [$t, $a['susu_product_id']]); $a['customer'] = one('SELECT * FROM customers WHERE tenant_id = ? AND id = ?', [$t, $a['customer_id']]);
    return $a;
}
/** Contribution dates. Daily contributions fall only on the route's collection days. A month that is too short uses its last day. */
function susu_dates(string $frequency, array $days, string $start, int $count): array
{
    $first = new DateTimeImmutable($start); $r = [];
    if ($frequency === 'daily') { for ($d = $first; count($r) < $count; $d = $d->modify('+1 day')) { if (in_array(strtolower($d->format('D')), $days, true)) { $r[] = $d->format('Y-m-d'); } } return $r; }
    for ($i = 0; $i < $count; $i++) { if ($frequency === 'weekly') { $r[] = $first->modify('+' . $i * 7 . ' days')->format('Y-m-d'); continue; } $m = $first->modify('first day of this month')->modify("+$i months"); $r[] = $m->setDate((int) $m->format('Y'), (int) $m->format('n'), min((int) $first->format('j'), (int) $m->format('t')))->format('Y-m-d'); }
    return $r;
}
/** Writes the expected contributions of a cycle and makes it the current one. */
function start_cycle(int $t, int $account, array $product, ?int $route, int $cycle, string $start, string $amount): void
{
    $days = $route === null ? array_keys(WEEK_DAYS) : route_days(q('SELECT collection_days FROM collection_routes WHERE tenant_id = ? AND id = ?', [$t, $route])->fetchColumn() ?: null);
    $dates = susu_dates($product['frequency'], $days, $start, (int) $product['cycle_contributions']);
    foreach ($dates as $i => $d) { q('INSERT INTO susu_schedules (tenant_id, susu_account_id, cycle_no, sequence_no, due_date, expected_amount) VALUES (?,?,?,?,?,?)', [$t, $account, $cycle, $i + 1, $d, $amount]); }
    q("UPDATE susu_accounts SET cycle_no = ?, cycle_start = ?, cycle_end = ?, contribution_amount = ?, status = 'active' WHERE tenant_id = ? AND id = ?", [$cycle, $dates[0], $dates[array_key_last($dates)], $amount, $t, $account]);
}
/** Spreads the cycle's collections over its dates, oldest first. Safe to repeat. */
function refresh_susu(int $t, int $account): void
{
    $a = one('SELECT cycle_no FROM susu_accounts WHERE tenant_id = ? AND id = ?', [$t, $account]); $today = (string) q('SELECT business_date FROM tenant_settings WHERE tenant_id = ?', [$t])->fetchColumn();
    $left = (string) q("SELECT COALESCE(SUM(amount),0) FROM susu_collections WHERE tenant_id = ? AND susu_account_id = ? AND cycle_no = ? AND status = 'posted' AND reversal_of_id IS NULL", [$t, $account, $a['cycle_no']])->fetchColumn();
    foreach (q('SELECT * FROM susu_schedules WHERE tenant_id = ? AND susu_account_id = ? AND cycle_no = ? ORDER BY sequence_no', [$t, $account, $a['cycle_no']])->fetchAll() as $r) {
        $got = bccomp($left, $r['expected_amount'], 4) >= 0 ? $r['expected_amount'] : $left; $left = bcsub($left, $got, 4);
        $status = bccomp($got, $r['expected_amount'], 4) === 0 ? 'paid' : ($r['due_date'] < $today ? 'missed' : (bccomp($got, '0', 4) > 0 ? 'part_paid' : 'due'));
        if ($status !== $r['status'] || bccomp($got, $r['received_amount'], 4) !== 0) { q('UPDATE susu_schedules SET received_amount = ?, status = ? WHERE tenant_id = ? AND id = ?', [$got, $status, $t, $r['id']]); }
    }
}
/** Progress of the current cycle: contributions in all, paid, left, due by now but unpaid, and the amount behind. */
function susu_progress(int $t, array $a, string $today): array
{
    $r = one("SELECT COUNT(*) AS total, COALESCE(SUM(status = 'paid'),0) AS paid, COALESCE(SUM(status <> 'paid' AND due_date <= ?),0) AS due, COALESCE(SUM(status <> 'paid' AND due_date < ?),0) AS missed, COALESCE(SUM(IF(due_date < ?, expected_amount - received_amount, 0)),0) AS behind, COALESCE(SUM(received_amount),0) AS received FROM susu_schedules WHERE tenant_id = ? AND susu_account_id = ? AND cycle_no = ?", [$today, $today, $today, $t, $a['id'], $a['cycle_no']]);
    foreach (['total', 'paid', 'due', 'missed'] as $k) { $r[$k] = (int) $r[$k]; } $r['left'] = $r['total'] - $r['paid'];
    return $r;
}
/** A payout request that is waiting for approval or for the teller. Nothing is collected meanwhile, so the amount cannot change. */
function payout_request(int $t, int $account, bool $lock = false): ?array { return one("SELECT * FROM approval_requests WHERE tenant_id = ? AND action_code = 'susu.payout' AND subject_type = 'susu_account' AND subject_id = ? AND status IN ('pending','approved') ORDER BY id DESC LIMIT 1" . ($lock ? ' FOR UPDATE' : ''), [$t, $account]); }
function commission_taken(int $t, array $a): bool { return one("SELECT id FROM susu_payouts WHERE tenant_id = ? AND susu_account_id = ? AND cycle_no = ? AND status = 'posted' AND reversal_of_id IS NULL AND commission_amount > 0 LIMIT 1", [$t, $a['id'], $a['cycle_no']]) !== null; }
/** This cycle's commission on an amount paid in. */
function susu_commission(array $a, string $gross, int $decimals): string
{
    $p = $a['product']; $c = match ($p['commission_method']) { 'one_contribution' => $a['contribution_amount'], 'fixed' => $p['commission_amount'], default => money_round(bcdiv(bcmul($gross, (string) $p['commission_rate'], 12), '100', 12), $decimals) };
    return bccomp($c, $gross, 4) > 0 ? $gross : bcadd($c, '0', 4);
}
/** What the customer would receive now, and whether the cycle has ended. */
function payout_figures(int $t, array $a, array $day): array
{
    $p = susu_progress($t, $a, $day['business_date']); $gross = $a['balance']; $fee = commission_taken($t, $a) ? '0.0000' : susu_commission($a, $gross, (int) $day['currency_decimals']);
    return ['gross' => $gross, 'commission' => $fee, 'net' => bcsub($gross, $fee, 4), 'early' => $p['left'] > 0 && $day['business_date'] < $a['cycle_end'], 'progress' => $p];
}

/** The cash account that takes a contribution: the collector's own on their route, otherwise the person's open till. */
function collecting_cash(int $t, array $day, array $account): array
{
    $c = $account['route_id'] === null ? null : route_collector($t, (int) $account['route_id']);
    if ($c !== null && (int) $c['collector_user_id'] === (int) $GLOBALS['kudixAccount']['id']) { $cash = lock_cash($t, (int) $c['cash_account_id']); need(waiting_remittance($t, (int) $cash['id']) === null, 'You have handed over your cash and a teller has not received it yet. Collect again after that, or cancel the handover.'); return ['cash' => $cash, 'session' => null, 'channel' => 'field']; }
    need(one("SELECT id FROM tellers WHERE tenant_id = ? AND user_id = ? AND status = 'active'", [$t, $GLOBALS['kudixAccount']['id']]) !== null, 'You are not the collector of this route.');
    $till = my_till($t, $day); return ['cash' => $till['cash'], 'session' => $till['session'], 'channel' => 'branch'];
}
/** Records whole contributions and returns the receipt number. $agent: branch and wallet journal lines, when an agent took the cash. */
function post_collection(int $t, array $day, int $id, int $times, string $proof, ?string $notes, ?array $agent = null): string
{
    $a = one('SELECT id, route_id FROM susu_accounts WHERE tenant_id = ? AND id = ?', [$t, $id]); need($a !== null, 'That susu account was not found.'); $from = $agent === null ? collecting_cash($t, $day, $a) : ['cash' => ['id' => null, 'branch_id' => $agent['branch']], 'session' => null, 'channel' => 'agent']; $cash = $from['cash']; $route = $a['route_id']; $a = lock_susu($t, $id); $me = (int) $GLOBALS['kudixAccount']['id']; $cur = $a['currency'];
    need($a['route_id'] === $route, 'This account has just moved to another route. Open it again.'); need($a['status'] === 'active', 'This susu account is ' . $a['status'] . ' and cannot take contributions.'); need($a['customer']['status'] === 'active', 'This customer is not active.'); need(!is_own_customer($t, $me, (int) $a['customer_id']), 'Staff cannot handle transactions on their own account. Ask a colleague.');
    need($day['allow_interbranch'] || (int) $cash['branch_id'] === (int) $a['branch_id'], 'Your institution allows transactions only at the account\'s own branch.'); need(payout_request($t, $id) === null, 'A payout of this account is waiting. Finish or cancel it first.'); need(isset(SUSU_PROOF[$proof]), 'Choose how the customer confirmed.');
    $p = susu_progress($t, $a, $day['business_date']); need($p['left'] > 0, 'Every contribution of this cycle has been paid. Pay the customer out and start the next cycle.'); need($times >= 1 && $times <= $p['left'], 'Enter between 1 and ' . $p['left'] . ' contributions.');
    $amount = bcmul($a['contribution_amount'], (string) $times, 4); $b = (int) $a['branch_id']; $cust = (int) $a['customer_id']; $date = $day['business_date']; $fee = '0';
    if ($a['product']['commission_timing'] === 'first_contribution' && !commission_taken($t, $a)) { $fee = susu_commission($a, bcadd($a['balance'], $amount, 4), (int) $day['currency_decimals']); }
    $ref = tenant_number($t, 'receipt_sc', 'SC-'); $gl = gl_account($t, 'susu.control', $date, $b, (int) $a['susu_product_id']);
    $lines = [...($agent === null ? [[(int) $cash['branch_id'], (int) $cash['gl_account_id'], $amount, $cust, 'cash_account', (int) $cash['id']]] : $agent['lines']), [$b, $gl, '-' . $amount, $cust, 'susu_account', $id]];
    if (bccomp($fee, '0', 4) > 0) { $lines[] = [$b, $gl, $fee, $cust, 'susu_account', $id]; $lines[] = [$b, gl_account($t, 'susu.commission_income', $date, $b, (int) $a['susu_product_id']), '-' . $fee, $cust, 'susu_commission', $id]; }
    $j = post_journal($t, ['branch' => (int) $cash['branch_id'], 'date' => $date, 'currency' => $cur, 'source' => 'susu', 'reference' => $ref, 'description' => 'Susu contribution ' . $a['account_number'] . ' ' . $a['customer']['display_name']], $lines);
    if ($agent === null) { move_cash($t, $cash, $from['session'], 'in', $amount, ['journal' => $j, 'date' => $date, 'type' => 'susu_collection', 'source' => 'susu', 'reference' => $ref, 'customer' => $cust]); }
    $after = bcadd($a['balance'], $amount, 4);
    q("INSERT INTO susu_collections (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, created_by, posted_by, notes, susu_account_id, collector_user_id, cash_account_id, receipt_number, cycle_no, contributions_count, balance_after, confirmation_method, captured_at) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?,?,?, UTC_TIMESTAMP())",
        [$t, $b, $ref, $date, $cur, $amount, $from['channel'], $j, $me, $me, $notes ?: null, $id, $me, $cash['id'], $ref, $a['cycle_no'], $times, $after, $proof]);
    if (bccomp($fee, '0', 4) > 0) { q("INSERT INTO susu_payouts (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, created_by, posted_by, notes, susu_account_id, cycle_no, gross_amount, commission_amount) VALUES (?,?,?,?,?, 0, 'posted', 'system', ?,?,?, 'Commission', ?,?,?,?)", [$t, $b, "$ref-C", $date, $cur, $j, $me, $me, $id, $a['cycle_no'], $fee, $fee]); }
    q('UPDATE susu_accounts SET balance = ? WHERE tenant_id = ? AND id = ?', [bcsub($after, $fee, 4), $t, $id]); refresh_susu($t, $id);
    tell_customer($t, 'susu.contribution', $cust, ['amount' => money($amount, $cur), 'account' => $a['account_number'], 'balance' => money(bcsub($after, $fee, 4), $cur), 'receipt' => $ref], $ref);
    audit('susu.collected', 'success', ['branch_id' => $b, 'target_type' => 'susu_receipt', 'target_id' => $ref, 'after' => ['account' => $a['account_number'], 'amount' => $amount, 'contributions' => $times, 'commission' => $fee, 'journal' => $j]]);
    return $ref;
}
/** Checks a payout before it is requested or paid. Returns its figures. */
function check_payout(int $t, array $day, array $a, array $r, int $branch): array
{
    need($a['status'] === 'active', 'This susu account is ' . $a['status'] . '.'); need($a['customer']['status'] === 'active', 'This customer is not active.'); need(bccomp($a['balance'], '0', 4) > 0, 'There is nothing to pay out.');
    need($day['allow_interbranch'] || $branch === (int) $a['branch_id'], 'Your institution allows transactions only at the account\'s own branch.'); $f = payout_figures($t, $a, $day);
    need(!$f['early'] || $a['product']['early_payout_allowed'], 'This cycle ends on ' . show_date($a['cycle_end']) . ', or when all contributions are paid. This product does not allow an earlier payout.');
    if ($r['next'] === 'new') { need(parse_date($r['next_start']) !== null && $r['next_start'] >= $day['business_date'], 'The next cycle can start today or later.'); need((bool) $a['product']['is_active'], 'This product is no longer offered. Finish the account instead of starting a new cycle.'); check_contribution($a['product'], $r['next_amount'], $a['currency']); }
    return $f;
}
function check_contribution(array $product, string $amount, string $currency): void
{
    need(bccomp($amount, '0', 4) > 0 && bccomp($amount, $product['min_contribution'], 4) >= 0, 'The smallest contribution for this product is ' . money($product['min_contribution'], $currency) . '.');
    need($product['commission_method'] !== 'fixed' || bccomp($product['commission_amount'], $amount, 4) <= 0, 'The contribution must be at least the commission of ' . money($product['commission_amount'], $currency) . '.');
}
/**
 * Pays out the whole balance. $r: account, method (cash or savings), to, next (new or finish), next_start, next_amount.
 * $till is needed only when cash is paid. Returns the receipt number.
 */
function post_payout(int $t, array $day, array $r, ?array $till, int $branch, int $maker, ?int $request): string
{
    $id = (int) $r['account']; $a = lock_susu($t, $id); $me = (int) $GLOBALS['kudixAccount']['id']; foreach ([$maker, $me] as $who) { need(!is_own_customer($t, $who, (int) $a['customer_id']), 'Staff cannot handle transactions on their own account. Ask a colleague.'); }
    if ($request === null) { need(payout_request($t, $id, true) === null, 'A payout of this account is already waiting.'); } $f = check_payout($t, $day, $a, $r, $branch); if ($request !== null) { request_done($t, $request); }
    $b = (int) $a['branch_id']; $cust = (int) $a['customer_id']; $date = $day['business_date']; $approver = $request === null ? null : approver_of($t, $request); $pays = bccomp($f['net'], '0', 4) > 0; $to = $pays && $r['method'] === 'savings' ? (int) $r['to'] : null;
    $lines = [[$b, gl_account($t, 'susu.control', $date, $b, (int) $a['susu_product_id']), $f['gross'], $cust, 'susu_account', $id], [$b, gl_account($t, 'susu.commission_income', $date, $b, (int) $a['susu_product_id']), '-' . $f['commission'], $cust, 'susu_commission', $id]];
    if ($to !== null) {
        $accounts = lock_accounts($t, [$to]); need((int) $accounts[$to]['customer_id'] === $cust, 'Choose a savings account of the same customer.'); check_paying_in($t, $accounts[$to], $f['net']);
        $ref = post_receipt($t, $day, $accounts, [[$to, 'susu_payout', 'credit', $f['net'], null]], null, ['prefix' => 'SP', 'branch' => $branch, 'notes' => 'From susu account ' . $a['account_number'], 'maker' => $maker, 'approver' => $approver, 'lines' => $lines]); $j = (int) q('SELECT journal_entry_id FROM savings_transactions WHERE tenant_id = ? AND reference = ?', [$t, $ref])->fetchColumn();
    } else {
        need(!$pays || $till !== null, 'Cash is paid out at an open till.'); $ref = tenant_number($t, 'receipt_sp', 'SP-'); if ($pays) { $lines[] = [(int) $till['cash']['branch_id'], (int) $till['cash']['gl_account_id'], '-' . $f['net'], $cust, 'cash_account', (int) $till['cash']['id']]; }
        $j = post_journal($t, ['branch' => $branch, 'date' => $date, 'currency' => $a['currency'], 'source' => 'susu', 'reference' => $ref, 'description' => 'Susu payout ' . $a['account_number'] . ' ' . $a['customer']['display_name']], $lines);
        if ($pays) { move_cash($t, $till['cash'], $till['session'], 'out', $f['net'], ['journal' => $j, 'date' => $date, 'type' => 'susu_payout', 'source' => 'susu', 'reference' => $ref, 'customer' => $cust, 'maker' => $maker, 'approver' => $approver]); }
    }
    q("INSERT INTO susu_payouts (tenant_id, branch_id, reference, txn_date, currency, amount, status, journal_entry_id, created_by, approved_by, approved_at, posted_by, notes, susu_account_id, cycle_no, gross_amount, commission_amount, payout_method, savings_account_id, teller_session_id) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [$t, $b, $ref, $date, $a['currency'], $f['net'], $j, $maker, $approver, $approver === null ? null : gmdate('Y-m-d H:i:s'), $me, $f['early'] ? 'Paid before the cycle ended' : null, $id, $a['cycle_no'], $f['gross'], $f['commission'], $to !== null ? 'savings' : 'cash', $to, $to === null && $pays ? $till['session']['id'] : null]);
    q("UPDATE susu_accounts SET balance = 0, status = 'completed' WHERE tenant_id = ? AND id = ?", [$t, $id]); if ($r['next'] === 'new') { start_cycle($t, $id, $a['product'], $a['route_id'] === null ? null : (int) $a['route_id'], (int) $a['cycle_no'] + 1, $r['next_start'], $r['next_amount']); }
    tell_customer($t, 'susu.payout', $cust, ['amount' => money($f['net'], $a['currency']), 'account' => $a['account_number'], 'receipt' => $ref], $ref);
    audit('susu.paid_out', 'success', ['branch_id' => $b, 'target_type' => 'susu_receipt', 'target_id' => $ref, 'after' => ['account' => $a['account_number'], 'cycle' => $a['cycle_no'], 'gross' => $f['gross'], 'commission' => $f['commission'], 'net' => $f['net'], 'method' => $to !== null ? 'savings' : 'cash', 'early' => $f['early'], 'next' => $r['next'], 'journal' => $j]]);
    return $ref;
}

/** Copies a posted commission or payout as its reversal. */
function reverse_payout_row(int $t, array $p, string $ref, string $date, int $journal, string $reason, int $maker, ?int $approver, ?int $session): void
{
    q("INSERT INTO susu_payouts (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, susu_account_id, cycle_no, gross_amount, commission_amount, payout_method, savings_account_id, teller_session_id) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [$t, $p['branch_id'], $ref, $date, $p['currency'], $p['amount'], $p['channel'], $journal, $p['id'], $reason, $maker, $approver, $approver === null ? null : gmdate('Y-m-d H:i:s'), $GLOBALS['kudixAccount']['id'], 'Reversal of ' . $p['reference'], $p['susu_account_id'], $p['cycle_no'], $p['gross_amount'], $p['commission_amount'], $p['payout_method'], $p['savings_account_id'], $session]);
    q("UPDATE susu_payouts SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $p['id']]);
}
/** Finds and locks the cash account that a susu receipt used, ready for the cash to go back. */
function returning_cash(int $t, array $day, array $row): array
{
    $cash = lock_cash($t, (int) $row['cash_account_id']); $s = null;
    if ($cash['cash_type'] === 'till') { $s = till_session($t, (int) $cash['id']); need($s !== null && $s['business_date'] === $day['business_date'], $cash['name'] . ' must be open, because the cash goes back through the same till.'); }
    else { need(waiting_remittance($t, (int) $cash['id']) === null, 'The collector has handed over cash that a teller has not received yet. Finish that first.'); }
    return [$cash, $s];
}
/** Reverses a contribution, and the commission taken from it. */
function reverse_collection(int $t, array $day, string $ref, string $reason, int $maker, ?int $approver): string
{
    $c = one('SELECT * FROM susu_collections WHERE tenant_id = ? AND reference = ?', [$t, $ref]); need($c !== null, 'That receipt was not found.'); $row = one("SELECT * FROM cash_transactions WHERE tenant_id = ? AND source_type = 'susu' AND source_reference = ?", [$t, $ref]); [$cash, $s] = $row === null ? [null, null] : returning_cash($t, $day, $row);
    $a = lock_susu($t, (int) $c['susu_account_id']); $c = one('SELECT * FROM susu_collections WHERE tenant_id = ? AND id = ?', [$t, $c['id']]); need($c['status'] === 'posted' && $c['reversal_of_id'] === null, 'This receipt has already been reversed.'); need((int) $c['cycle_no'] === (int) $a['cycle_no'] && in_array($a['status'], ['active', 'suspended'], true), 'This cycle has been paid out. Reverse the payout first.');
    need(payout_request($t, (int) $a['id']) === null, 'A payout of this account is waiting. Finish or cancel it first.'); need(!is_own_customer($t, (int) $GLOBALS['kudixAccount']['id'], (int) $a['customer_id']), 'Staff cannot handle transactions on their own account. Ask a colleague.');
    $fee = one("SELECT * FROM susu_payouts WHERE tenant_id = ? AND reference = ? AND status = 'posted'", [$t, $ref . '-C']); $left = bcadd(bcsub($a['balance'], $c['amount'], 4), $fee['commission_amount'] ?? '0', 4); need(bccomp($left, '0', 4) >= 0, 'The account no longer holds enough to reverse this.');
    need($row === null || bccomp($cash['balance'], $c['amount'], 4) >= 0, ($cash['name'] ?? '') . ' holds only ' . money($cash['balance'] ?? '0', $c['currency']) . '. The cash for this receipt must go back from there.');
    $new = tenant_number($t, 'receipt_rv', 'RV-'); $j = reverse_journal($t, (int) $c['journal_entry_id'], $day['business_date'], $new, $reason);
    if ($row !== null) { move_cash($t, $cash, $s, 'out', $c['amount'], ['journal' => $j, 'date' => $day['business_date'], 'type' => 'susu_collection', 'source' => 'susu', 'reference' => $new, 'customer' => (int) $a['customer_id'], 'maker' => $maker, 'approver' => $approver, 'reversal_of' => (int) $row['id'], 'reason' => $reason]); }
    q("INSERT INTO susu_collections (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, susu_account_id, collector_user_id, cash_account_id, receipt_number, cycle_no, contributions_count, balance_after, captured_at) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, UTC_TIMESTAMP())",
        [$t, $c['branch_id'], $new, $day['business_date'], $c['currency'], $c['amount'], $c['channel'], $j, $c['id'], $reason, $maker, $approver, $approver === null ? null : gmdate('Y-m-d H:i:s'), $GLOBALS['kudixAccount']['id'], "Reversal of $ref", $a['id'], $c['collector_user_id'], $c['cash_account_id'], $new, $c['cycle_no'], $c['contributions_count'], $left]);
    q("UPDATE susu_collections SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $c['id']]); if ($fee !== null) { reverse_payout_row($t, $fee, "$new-C", $day['business_date'], $j, $reason, $maker, $approver, null); }
    q('UPDATE susu_accounts SET balance = ? WHERE tenant_id = ? AND id = ?', [$left, $t, $a['id']]); refresh_susu($t, (int) $a['id']);
    tell_cancelled($t, $ref, $new, [[$a['customer_id'], money($c['amount'], $c['currency']), $a['account_number']]]);
    audit('susu.collection_reversed', 'success', ['branch_id' => $c['branch_id'], 'target_type' => 'susu_receipt', 'target_id' => $ref, 'reason' => $reason, 'after' => ['reversal' => $new, 'journal' => $j]]);
    return $new;
}
/** Takes a payout back and reopens its cycle. Possible until the next cycle has received money. */
function reverse_payout(int $t, array $day, string $ref, string $reason, int $maker, ?int $approver): string
{
    $find = static fn(): ?array => one('SELECT * FROM susu_payouts WHERE tenant_id = ? AND reference = ?', [$t, $ref]); $p = $find(); need($p !== null && $p['channel'] !== 'system', 'That payout was not found.'); $row = one("SELECT * FROM cash_transactions WHERE tenant_id = ? AND source_type = 'susu' AND source_reference = ?", [$t, $ref]); $cash = $s = null; if ($row !== null) { [$cash, $s] = returning_cash($t, $day, $row); }
    $id = (int) $p['susu_account_id']; $a = lock_susu($t, $id); $p = $find(); need($p['status'] === 'posted' && $p['reversal_of_id'] === null, 'This receipt has already been reversed.'); $next = (int) $a['cycle_no'] === (int) $p['cycle_no'] + 1; need(!is_own_customer($t, (int) $GLOBALS['kudixAccount']['id'], (int) $a['customer_id']), 'Staff cannot handle transactions on their own account. Ask a colleague.');
    need(($a['status'] === 'completed' && (int) $a['cycle_no'] === (int) $p['cycle_no']) || ($next && in_array($a['status'], ['active', 'suspended'], true)), 'This account has moved on since the payout, so it cannot be reversed.');
    need(!$next || one("SELECT id FROM susu_collections WHERE tenant_id = ? AND susu_account_id = ? AND cycle_no = ? AND status = 'posted' AND reversal_of_id IS NULL LIMIT 1", [$t, $id, $a['cycle_no']]) === null, 'The next cycle has already received money. Reverse those contributions first.');
    if ($p['payout_method'] === 'savings') { $new = reverse_receipt($t, $day, $ref, $reason, $maker, $approver, true); $j = (int) q('SELECT journal_entry_id FROM savings_transactions WHERE tenant_id = ? AND reference = ?', [$t, $new])->fetchColumn(); }
    else { $new = tenant_number($t, 'receipt_rv', 'RV-'); $j = reverse_journal($t, (int) $p['journal_entry_id'], $day['business_date'], $new, $reason); if ($row !== null) { move_cash($t, $cash, $s, 'in', $p['amount'], ['journal' => $j, 'date' => $day['business_date'], 'type' => 'susu_payout', 'source' => 'susu', 'reference' => $new, 'customer' => (int) $a['customer_id'], 'maker' => $maker, 'approver' => $approver, 'reversal_of' => (int) $row['id'], 'reason' => $reason]); } }
    reverse_payout_row($t, $p, $new, $day['business_date'], $j, $reason, $maker, $approver, $s === null ? null : (int) $s['id']);
    // The next cycle's dates were only a plan. No money was recorded against them.
    if ($next) { q('DELETE FROM susu_schedules WHERE tenant_id = ? AND susu_account_id = ? AND cycle_no = ? AND received_amount = 0', [$t, $id, $a['cycle_no']]); } $c = one('SELECT MIN(due_date) AS a, MAX(due_date) AS b, MAX(expected_amount) AS n FROM susu_schedules WHERE tenant_id = ? AND susu_account_id = ? AND cycle_no = ?', [$t, $id, $p['cycle_no']]);
    q("UPDATE susu_accounts SET cycle_no = ?, cycle_start = ?, cycle_end = ?, contribution_amount = ?, balance = ?, status = 'active' WHERE tenant_id = ? AND id = ?", [$p['cycle_no'], $c['a'], $c['b'], $c['n'], $p['gross_amount'], $t, $id]); refresh_susu($t, $id);
    tell_cancelled($t, $ref, $new, [[$a['customer_id'], money($p['amount'], $p['currency']), $a['account_number']]]);
    audit('susu.payout_reversed', 'success', ['branch_id' => $p['branch_id'], 'target_type' => 'susu_receipt', 'target_id' => $ref, 'reason' => $reason, 'after' => ['reversal' => $new, 'journal' => $j]]);
    return $new;
}

/** A teller counts a collector's cash into the open till. The collector's account is emptied; an approved difference is written to its own ledger account. */
function receive_remittance(int $t, array $day, int $id, string $counted): array
{
    $find = static fn(string $lock = ''): ?array => one("SELECT * FROM collector_remittances WHERE tenant_id = ? AND id = ? AND status IN ('initiated','approved')$lock", [$t, $id]); $gone = 'This handover is no longer waiting.'; $x = $find(); need($x !== null, $gone);
    $l = one("SELECT cash_account_id FROM tellers WHERE tenant_id = ? AND user_id = ? AND status = 'active'", [$t, $GLOBALS['kudixAccount']['id']]); need($l !== null, 'You need a till to receive cash.'); $ids = [(int) $x['from_cash_account_id'], (int) $l['cash_account_id']]; sort($ids); foreach ($ids as $i) { lock_cash($t, $i); }
    $till = my_till($t, $day); $from = lock_cash($t, (int) $x['from_cash_account_id']); $x = $find(' FOR UPDATE'); need($x !== null, $gone); need((int) $till['cash']['branch_id'] === (int) $x['branch_id'], 'Cash is handed over in the collector\'s own branch.');
    $me = (int) $GLOBALS['kudixAccount']['id']; $own = second_person($day, in_array($me, [(int) $x['collector_user_id'], (int) $x['created_by']], true) ? $me : 0, $x['amount'], 'Someone else must receive this cash.'); need(bccomp($counted, $x['amount'], 4) === 0, 'You counted ' . money($counted, $x['currency']) . ', but the collector declared ' . money($x['amount'], $x['currency']) . '. Count again together. If your count is right, the collector cancels and hands over the right amount.');
    need(bccomp($from['balance'], $x['expected_amount'], 4) === 0, 'The collector\'s balance has changed. Ask them to cancel this handover and start again.'); $b = (int) $x['branch_id']; $d = $x['difference']; $short = bccomp($d, '0', 4) < 0; $n = ltrim($d, '-'); $diff = bccomp($d, '0', 4) !== 0; $date = $day['business_date'];
    $lines = [[$b, (int) $till['cash']['gl_account_id'], $x['amount'], null, 'cash_account', (int) $till['cash']['id']], [$b, (int) $from['gl_account_id'], '-' . $x['expected_amount'], null, 'cash_account', (int) $from['id']]]; if ($diff) { $lines[] = [$b, gl_account($t, $short ? 'cash.shortage' : 'cash.overage', $date, $b), $short ? $n : '-' . $n, null, 'collector_remittance', $id]; }
    $j = post_journal($t, ['branch' => $b, 'date' => $date, 'currency' => $x['currency'], 'source' => 'susu', 'reference' => $x['reference'], 'description' => 'Cash from ' . $from['name']], $lines); $o = ['journal' => $j, 'date' => $date, 'source' => 'collector_remittance', 'reference' => $x['reference'], 'maker' => (int) $x['collector_user_id'], 'approver' => $x['approved_by'] === null ? null : (int) $x['approved_by']];
    if ($diff && !$short) { move_cash($t, $from, null, 'in', $n, ['type' => 'overage', 'notes' => $x['difference_reason']] + $o); } move_cash($t, $from, null, 'out', $x['amount'], ['type' => 'remittance'] + $o); if ($diff && $short) { move_cash($t, $from, null, 'out', $n, ['type' => 'shortage', 'notes' => $x['difference_reason']] + $o); } move_cash($t, $till['cash'], $till['session'], 'in', $x['amount'], ['type' => 'remittance'] + $o);
    q("UPDATE collector_remittances SET status = 'posted', txn_date = ?, journal_entry_id = ?, posted_by = ?, teller_session_id = ? WHERE tenant_id = ? AND id = ?", [$date, $j, $GLOBALS['kudixAccount']['id'], $till['session']['id'], $t, $id]);
    audit('remittance.received', 'success', ['branch_id' => $b, 'target_type' => 'collector_remittance', 'target_id' => $id, 'after' => ['reference' => $x['reference'], 'amount' => $x['amount'], 'difference' => $d, 'journal' => $j, 'own_entry' => $own]]);
    return $x;
}
/** Sends received cash back to the collector's account, with any shortage or overage. */
function reverse_remittance(int $t, array $day, string $ref, string $reason, int $maker, ?int $approver): string
{
    $find = static fn(string $lock = ''): ?array => one("SELECT * FROM collector_remittances WHERE tenant_id = ? AND reference = ?$lock", [$t, $ref]); $x = $find(); need($x !== null, 'That handover was not found.'); $rows = q("SELECT * FROM cash_transactions WHERE tenant_id = ? AND source_type = 'collector_remittance' AND source_reference = ? ORDER BY id DESC", [$t, $ref])->fetchAll();
    $ids = array_unique(array_map('intval', array_column($rows, 'cash_account_id'))); sort($ids); $cash = $s = []; foreach ($ids as $i) { [$cash[$i], $s[$i]] = returning_cash($t, $day, ['cash_account_id' => $i]); } $x = $find(' FOR UPDATE'); need($x['status'] === 'posted' && $x['reversal_of_id'] === null, 'This handover has already been reversed.');
    $new = tenant_number($t, 'receipt_rv', 'RV-'); $date = $day['business_date']; $j = reverse_journal($t, (int) $x['journal_entry_id'], $date, $new, $reason);
    foreach ($rows as $r) { $i = (int) $r['cash_account_id']; move_cash($t, $cash[$i], $s[$i], $r['direction'] === 'in' ? 'out' : 'in', $r['amount'], ['journal' => $j, 'date' => $date, 'type' => $r['txn_type'], 'source' => 'collector_remittance', 'reference' => $new, 'maker' => $maker, 'approver' => $approver, 'reversal_of' => (int) $r['id'], 'reason' => $reason]); }
    $by = $approver === null ? null : gmdate('Y-m-d H:i:s');
    q("INSERT INTO collector_remittances (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, collector_user_id, from_cash_account_id, teller_session_id, expected_amount, difference, difference_reason) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [$t, $x['branch_id'], $new, $date, $x['currency'], $x['amount'], $x['channel'], $j, $x['id'], $reason, $maker, $approver, $by, $GLOBALS['kudixAccount']['id'], "Reversal of $ref", $x['collector_user_id'], $x['from_cash_account_id'], $x['teller_session_id'], $x['expected_amount'], $x['difference'], $x['difference_reason']]);
    q("UPDATE collector_remittances SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $x['id']]); audit('remittance.reversed', 'success', ['branch_id' => $x['branch_id'], 'target_type' => 'collector_remittance', 'target_id' => $x['id'], 'reason' => $reason, 'after' => ['reversal' => $new, 'journal' => $j]]);
    return $new;
}
// KUDIX:BLOCK SUSU END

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

const LOAN_FREQUENCY = ['monthly' => 'Every month', 'weekly' => 'Every week', 'biweekly' => 'Every two weeks', 'daily' => 'Every day', 'quarterly' => 'Every three months', 'bullet' => 'Once, at the end'];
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
    $keep = ['code', 'name', 'repayment_frequency', 'interest_method', 'interest_rate', 'rate_period', 'day_count', 'grace_type', 'grace_instalments', 'non_working_day_rule', 'income_recognition', 'suspend_accrual_days', 'allocation_strategy', 'allocation_order', 'penalty_method', 'penalty_rate', 'penalty_amount', 'penalty_grace_days', 'penalty_cap_percent', 'early_settlement_rule', 'rebate_percent', 'min_guarantors', 'collateral_required', 'allow_refinance'];
    $r = array_intersect_key($product, array_flip($keep)); $r['fees'] = []; if ($product['non_working_day_rule'] !== 'none') { $r['holidays'] = holidays($t ?: (int) ($product['tenant_id'] ?? 0), $date); }
    foreach (q("SELECT * FROM fee_definitions WHERE tenant_id = ? AND loan_product_id = ? AND is_active = 1 AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) ORDER BY id", [$t, $product['id'], $date, $date]) as $f) {
        $v = $f['calculation'] === 'fixed' ? $f['amount'] : bcdiv(bcmul($principal, (string) $f['rate'], 12), '100', 12); if ($f['min_amount'] !== null && bccomp($v, $f['min_amount'], 12) < 0) { $v = $f['min_amount']; } if ($f['max_amount'] !== null && bccomp($v, $f['max_amount'], 12) > 0) { $v = $f['max_amount']; }
        $v = money_round($v, $decimals); if (bccomp($v, '0', 4) > 0) { $r['fees'][] = ['id' => (int) $f['id'], 'name' => $f['name'], 'kind' => $f['event_code'] === 'loan_insurance' ? 'insurance' : 'fee', 'when' => $f['collection'], 'amount' => $v, 'gl' => $f['income_gl_account_id']]; }
    }
    return $r;
}
function fees_total(array $terms, string $when): string { $s = '0'; foreach ($terms['fees'] as $f) { if ($f['when'] === $when) { $s = bcadd($s, $f['amount'], 4); } } return $s; }
/** Interest for one instalment period, as a fraction. A year is 12 months, 52 weeks or the product's days. A single repayment counts its term in months. */
function period_rate(array $x): string
{
    $year = bcmul((string) $x['interest_rate'], (string) ['month' => 12, 'year' => 1, 'week' => 52, 'day' => (int) $x['day_count']][$x['rate_period']], 12);
    return bcdiv($year, bcmul('100', (string) ['monthly' => 12, 'bullet' => 12, 'quarterly' => 4, 'weekly' => 52, 'biweekly' => 26, 'daily' => (int) $x['day_count']][$x['repayment_frequency']], 0), 20);
}
/** The date a number of instalment periods after another date. */
function plus_periods(string $frequency, string $date, int $n): string { return match ($frequency) { 'daily' => plus_days($date, $n), 'weekly' => plus_days($date, 7 * $n), 'biweekly' => plus_days($date, 14 * $n), 'quarterly' => plus_months($date, 3 * $n), default => plus_months($date, $n) }; }
function first_due(array $terms, string $start, int $term): string { return $terms['repayment_frequency'] === 'bullet' ? plus_months($start, $term) : plus_periods($terms['repayment_frequency'], $start, 1 + ($terms['grace_type'] === 'principal_and_interest' ? (int) $terms['grace_instalments'] : 0)); }
/** The number of instalments a customer pays: the term, less any instalments with nothing to pay. */
function paying_count(array $terms, int $term): int { return $terms['repayment_frequency'] === 'bullet' ? 1 : $term - ($terms['grace_type'] === 'principal_and_interest' ? (int) $terms['grace_instalments'] : 0); }
/** Splits an amount into equal parts. The last part takes the rounding difference. */
function split_even(string $total, int $n, int $decimals): array { $each = money_round(bcdiv($total, (string) $n, 12), $decimals); if (bccomp(bcmul($each, (string) ($n - 1), 4), $total, 4) > 0) { $each = bcadd(bcdiv($total, (string) $n, $decimals), '0', 4); } $r = array_fill(0, $n, $each); $r[$n - 1] = bcsub($total, bcmul($each, (string) ($n - 1), 4), 4); return $r; }
/** Instalments of a loan: number, due date, opening balance, principal, interest and fees. */
function loan_plan(array $x, string $principal, int $term, string $first, string $fees, int $dec): array
{
    $n = paying_count($x, $term); $r = period_rate($x); $f = $x['repayment_frequency']; $g = $x['grace_type'] === 'none' || $f === 'bullet' ? 0 : (int) $x['grace_instalments']; $rest = $x['grace_type'] === 'principal' ? $n - $g : $n; $skip = $n - $rest; $quiet = $x['grace_type'] === 'principal_and_interest' ? $g : 0; $int = $pri = [];
    if ($f === 'bullet') { $pri = [$principal]; $int = [money_round(bcmul(bcmul($principal, $r, 20), (string) $term, 20), $dec)]; }
    elseif ($x['interest_method'] === 'flat') { $int = split_even(money_round(bcmul(bcmul($principal, $r, 20), (string) $term, 20), $dec), $n, $dec); $pri = [...array_fill(0, $skip, '0.0000'), ...split_even($principal, $rest, $dec)]; }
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
/** With the three roles, whether the signed-in person is the one who approves that the guaranteed fund pays a loan of this branch: the General Manager. Their own entry needs no request. */
function gf_approver(int $branch): bool
{
    if (!function_exists('gf_only') || !gf_only()) { return false; } foreach (['approvals.approve', 'savings_transactions.approve'] as $k) { $s = $GLOBALS['kudixAccount']['permissions'][$k] ?? ''; if ($s !== 'tenant' && !($s === 'branch' && in_array($branch, my_branches(), true))) { return false; } } return true;
}
/** Records a repayment. $r: loan, amount, method (cash, savings, bank, gf, agent, provider, transfer), savings, signers, settle, note, and for an agent, a provider or a transfer the journal lines of their side with the way to store it. Returns the receipt number. */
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
        $ref = tenant_number($t, 'receipt_lr', 'LR-'); if ($r['method'] === 'cash') { need($till !== null, no_till()); $lines[] = [(int) $till['cash']['branch_id'], (int) $till['cash']['gl_account_id'], $amount, (int) $l['customer_id'], 'cash_account', (int) $till['cash']['id']]; } elseif (in_array($r['method'], ['agent', 'provider', 'transfer'], true)) { $lines = [...$lines, ...$r['lines']]; } else { $lines[] = [(int) $l['branch_id'], gl_account($t, 'bank.default', $date, (int) $l['branch_id']), $amount, (int) $l['customer_id'], null, null]; }
        $j = post_journal($t, ['branch' => $branch, 'date' => $date, 'currency' => $cur, 'source' => 'loan', 'reference' => $ref, 'description' => 'Loan repayment ' . loan_label($l)], $lines); if ($r['method'] === 'cash') { move_cash($t, $till['cash'], $till['session'], 'in', $amount, ['journal' => $j, 'date' => $date, 'type' => 'loan_repayment', 'source' => 'loan', 'reference' => $ref, 'customer' => (int) $l['customer_id'], 'maker' => $maker, 'approver' => $approver]); }
    }
    q("INSERT INTO loan_repayments (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, created_by, approved_by, approved_at, posted_by, notes, loan_id, repayment_type, method, principal_amount, interest_amount, fees_amount, penalty_amount, savings_account_id, teller_session_id) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [$t, $l['branch_id'], $ref, $date, $cur, $amount, $r['method'] === 'agent' ? 'agent' : ($r['store'] ?? 'branch'), $j, $maker, $approver, $approver === null ? null : gmdate('Y-m-d H:i:s'), $me, ($r['note'] ?? '') ?: null, $id, $type, $r['method'] === 'agent' ? 'cash' : ($r['store'] ?? $r['method']), $sum['principal'], $sum['interest'], $sum['fee'], $sum['penalty'], in_array($r['method'], ['savings', 'gf'], true) ? (int) $r['savings'] : null, $r['method'] === 'cash' ? $till['session']['id'] : null]); $pid = (int) $GLOBALS['db']->lastInsertId();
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
    $x = loan_terms($t, $p, $n, $day['business_date'], (int) $day['currency_decimals']); $number = check_digit_loan(tenant_number($t, 'loan', '3', 8)); q('INSERT INTO loans (tenant_id, branch_id, loan_number, loan_application_id, customer_id, loan_product_id, officer_user_id, currency, principal_amount, interest_method, interest_rate, rate_period, term_count, repayment_frequency, terms_snapshot) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', [$t, $a['branch_id'], $number, $a['id'], $a['customer_id'], $p['id'], $a['assigned_officer_id'], $day['currency'], $n, $p['interest_method'], $p['interest_rate'], $p['rate_period'], $term, $p['repayment_frequency'], json_encode($x, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE)]); $loan = (int) $GLOBALS['db']->lastInsertId();
    audit('loan.approved', 'success', ['branch_id' => $a['branch_id'], 'target_type' => 'loan', 'target_id' => $loan, 'after' => ['number' => $number, 'amount' => $n, 'term' => $term]]); return [$loan, $number];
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
    if ($r['method'] === 'gf' || $l['status'] === 'closed' || $r['repayment_type'] === 'recovery') { restore_gf($t, (int) $l['loan_application_id'], (int) $l['customer_id'], 'Payment ' . $ref . ' of loan ' . $l['loan_number'] . ' was reversed'); }
    tell_cancelled($t, $ref, $new, [[$l['customer_id'], money($r['amount'], $l['currency']), $l['loan_number']]]);
    audit('loan.repayment_reversed', 'success', ['branch_id' => $l['branch_id'], 'target_type' => 'loan', 'target_id' => $id, 'reason' => $reason, 'after' => ['receipt' => $ref, 'reversal' => $new, 'journal' => $j]]); return $new;
}
/** Takes back a payout before anything has been repaid. The loan waits to be paid out again. */
function reverse_disbursement(int $t, array $day, string $ref, string $reason, int $maker, int $approver): string
{
    $r = one('SELECT * FROM loan_disbursements WHERE tenant_id = ? AND reference = ?', [$t, $ref]); need($r !== null, 'That payout was not found.'); $id = (int) $r['loan_id']; [$new, $j] = undo_receipt($t, $day, $r, $reason, $maker, $approver); $l = lock_loan($t, $id); need_other($t, $l); $r = one('SELECT * FROM loan_disbursements WHERE tenant_id = ? AND id = ?', [$t, $r['id']]); $date = $day['business_date']; need($r['status'] === 'posted' && $r['reversal_of_id'] === null, 'This payout has already been reversed.');
    need(in_array($l['status'], LOAN_LIVE, true) && (int) $l['schedule']['version_no'] === (int) q("SELECT MAX(version_no) FROM loan_schedules WHERE tenant_id = ? AND loan_id = ? AND reason = 'original'", [$t, $id])->fetchColumn(), 'This loan has changed since the payout, so it cannot be reversed.'); need($l['refinanced_from_id'] === null, 'This loan paid off an older loan, so its payout cannot be reversed.'); need(one("SELECT id FROM loan_repayments WHERE tenant_id = ? AND loan_id = ? AND status = 'posted' AND reversal_of_id IS NULL LIMIT 1", [$t, $id]) === null, 'Reverse the repayments of this loan first.');
    need(one("SELECT id FROM loan_charges WHERE tenant_id = ? AND loan_id = ? AND loan_schedule_item_id IS NOT NULL AND status = 'posted' AND reversal_of_id IS NULL LIMIT 1", [$t, $id]) === null, 'Reverse the later charges on this loan first.'); reverse_loan_row($t, 'loan_disbursements', $r, $new, $date, $j, $reason, $maker, $approver);
    if (bccomp($l['accrued_interest'], '0', 4) !== 0) { post_journal($t, ['branch' => (int) $l['branch_id'], 'date' => $date, 'currency' => $l['currency'], 'source' => 'loan', 'reference' => $new, 'description' => 'Interest taken back ' . loan_label($l)], loan_lines($t, $l, $date, [['interest', neg(bcadd($l['accrued_interest'], '0', 4)), null], ['interest_income', bcadd($l['accrued_interest'], '0', 4), null]])); }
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
    $r[] = ['Amount within the product', bccomp($n, $p['min_amount'], 4) >= 0 && bccomp($n, $p['max_amount'], 4) <= 0, money($p['min_amount']) . ' to ' . money($p['max_amount'])];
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
const LOAN_A_YEAR = ['daily' => 365, 'weekly' => 52, 'biweekly' => 26, 'monthly' => 12, 'quarterly' => 4];
/** The product with the frequency chosen on the application, and its shortest and longest term in that frequency. */
function application_product(array $p, ?string $frequency): array
{
    $own = $p['repayment_frequency']; if ($frequency === null || $frequency === $own || $own === 'bullet' || !isset(LOAN_A_YEAR[$frequency])) { return $p; } $by = LOAN_A_YEAR[$frequency] / LOAN_A_YEAR[$own];
    return ['repayment_frequency' => $frequency, 'min_term' => max(1, (int) ceil($p['min_term'] * $by - 1e-9)), 'max_term' => max(1, (int) floor($p['max_term'] * $by + 1e-9))] + $p;
}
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
    return money_round(match ($product['repayment_frequency']) { 'daily' => bcdiv(bcmul($most, (string) $product['day_count'], 8), '12', 12), 'weekly' => bcdiv(bcmul($most, '52', 8), '12', 12), 'biweekly' => bcdiv(bcmul($most, '26', 8), '12', 12), 'quarterly' => bcdiv($most, '3', 12), 'bullet' => bcdiv($most, (string) $term, 12), default => $most }, $dec);
}
/** The stage that comes after an approval, or null when no more approval is needed. An optional stage is skipped when an earlier stage may approve the amount alone. */
function next_stage(int $t, int $product, int $after, string $amount): ?array
{
    $enough = false; foreach (q('SELECT s.*, r.name AS role_name FROM loan_product_stages s LEFT JOIN roles r ON r.tenant_id = s.tenant_id AND r.id = s.role_id WHERE s.tenant_id = ? AND s.loan_product_id = ? AND (r.id IS NULL OR r.is_active = 1) ORDER BY s.stage_no', [$t, $product]) as $s) { if ((int) $s['stage_no'] <= $after) { $enough = $enough || ($s['max_amount'] !== null && bccomp($amount, $s['max_amount'], 4) <= 0); continue; } if ($s['is_required'] || !$enough) { return $s; } } return null;
}
// KUDIX:BLOCK LOANS END

// KUDIX:BLOCK ACCOUNTING START
// Accounting: entries made by hand, balance checks, period and year closing, loan loss provisions and interest corrections.
//
//  * An entry made by hand is written at once but waits, outside the books, until a second person approves it.
//  * Control accounts follow customer, loan and cash records. They never take entries made by hand.
//  * Reports read posted journals only. Income, expense and cash flow leave out the year-end closing entry.

const ACCOUNT_TYPES = ['asset' => 'Asset', 'liability' => 'Liability', 'equity' => 'Equity', 'income' => 'Income', 'expense' => 'Expense'];
const ENTRY_TYPES = ['automatic' => 'Automatic', 'manual' => 'Ordinary entry', 'adjustment' => 'Period-end adjustment', 'opening' => 'Opening balance', 'reversal' => 'Reversal', 'closing' => 'Year-end closing'];
const HAND_ENTRIES = ['manual' => 'Ordinary entry', 'adjustment' => 'Period-end adjustment', 'opening' => 'Opening balance'];

/** Every ledger account by ID, in the order of its code. */
function gl_list(int $t): array { return array_column(q('SELECT * FROM gl_accounts WHERE tenant_id = ? ORDER BY code', [$t])->fetchAll(), null, 'id'); }
/** Accounts that take entries made by hand. */
function hand_accounts(int $t): array { return array_column(q('SELECT id, CONCAT(code, \' \', name) AS name FROM gl_accounts WHERE tenant_id = ? AND is_header = 0 AND is_control = 0 AND is_active = 1 ORDER BY code', [$t])->fetchAll(), 'name', 'id'); }
/**
 * Debits and credits of each account from posted journals: [account => [debit, credit]].
 * $where is an extra condition on l (lines) or j (entries), such as a branch filter.
 */
function gl_totals(int $t, ?string $from, ?string $to, string $where = '1 = 1', array $p = []): array
{
    $sql = "SELECT l.gl_account_id, SUM(l.debit) AS debit, SUM(l.credit) AS credit FROM journal_lines l JOIN journal_entries j ON j.tenant_id = l.tenant_id AND j.id = l.journal_entry_id AND j.status = 'posted' WHERE l.tenant_id = ?"; $v = [$t];
    if ($from !== null) { $sql .= ' AND j.entry_date >= ?'; $v[] = $from; } if ($to !== null) { $sql .= ' AND j.entry_date <= ?'; $v[] = $to; }
    $r = []; foreach (q("$sql AND $where GROUP BY l.gl_account_id", [...$v, ...$p]) as $x) { $r[(int) $x['gl_account_id']] = [$x['debit'], $x['credit']]; } return $r;
}
/** Debit less credit of one account. */
function gl_net(array $totals, int $id): string { return isset($totals[$id]) ? bcsub($totals[$id][0], $totals[$id][1], 4) : '0.0000'; }
/** Balance of ledger accounts now, debit less credit. */
function gl_balance(int $t, array $ids): string { $s = '0'; if ($ids === []) { return $s; } foreach (gl_totals($t, null, null, 'l.gl_account_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')', array_values($ids)) as $x) { $s = bcadd($s, bcsub($x[0], $x[1], 4), 4); } return $s; }
/** Accounts that a mapping key uses or has used. */
function mapped_accounts(int $t, string $key): array { return array_map('intval', q('SELECT DISTINCT m.gl_account_id FROM gl_mappings m JOIN gl_mapping_keys k ON k.id = m.mapping_key_id WHERE m.tenant_id = ? AND k.mapping_key = ?', [$t, $key])->fetchAll(PDO::FETCH_COLUMN)); }

/** Interest earned but not yet paid, rounded once for each branch and ledger account, as the ledger holds it. */
function interest_owed(int $t): string { $sum = '0'; foreach (interest_groups($t, (string) q('SELECT business_date FROM tenant_settings WHERE tenant_id = ?', [$t])->fetchColumn()) as $g) { $sum = bcadd($sum, money_round($g['owed'], 2), 4); } return $sum; }
/** Unpaid interest by branch and payable account, including the fraction of a pesewa left on closed accounts. */
function interest_groups(int $t, string $date): array
{
    $r = [];
    foreach (q("SELECT branch_id, savings_product_id, SUM(accrued_interest) AS owed FROM savings_accounts WHERE tenant_id = ? AND accrued_interest <> 0 GROUP BY branch_id, savings_product_id ORDER BY branch_id, savings_product_id", [$t]) as $x) { $b = (int) $x['branch_id']; $p = (int) $x['savings_product_id']; $k = $b . ':' . gl_account($t, 'savings.interest_payable', $date, $b, $p); $r[$k]['owed'] = bcadd($r[$k]['owed'] ?? '0', $x['owed'], 10); }
    return $r;
}
/** Compares customer, loan, agent and cash records with the ledger. Returns [name, records, ledger, kind, ledger account] for each. */
function day_checks(int $t): array
{
    $sum = static fn(string $sql, array $p = []): string => bcadd((string) q($sql, [$t, ...$p])->fetchColumn(), '0', 4); $gl = static fn(array $keys, int $sign): string => bcmul(gl_balance($t, array_unique(array_merge(...array_map(static fn($k) => mapped_accounts($t, $k), $keys)))), (string) $sign, 4);
    $cash = array_map('intval', q('SELECT DISTINCT gl_account_id FROM cash_accounts WHERE tenant_id = ?', [$t])->fetchAll(PDO::FETCH_COLUMN)); $main = static fn(string $k): ?int => mapped_accounts($t, $k)[0] ?? null;
    return [
        ['Savings balances', $sum('SELECT COALESCE(SUM(ledger_balance),0) FROM savings_accounts WHERE tenant_id = ?'), $gl(['savings.control'], -1), 'savings', $main('savings.control')],
        ['Interest owed to savers', interest_owed($t), $gl(['savings.interest_payable'], -1), 'savings', $main('savings.interest_payable')],
        ['Susu balances', $sum('SELECT COALESCE(SUM(balance),0) FROM susu_accounts WHERE tenant_id = ?'), $gl(['susu.control'], -1), 'susu', $main('susu.control')],
        ['Fixed deposits', $sum("SELECT COALESCE(SUM(principal),0) FROM fixed_deposits WHERE tenant_id = ? AND status IN ('active','matured')"), $gl(['fixed_deposit.control'], -1), 'fixed_deposit', $main('fixed_deposit.control')],
        ['Interest owed on fixed deposits', $sum("SELECT COALESCE(SUM(ROUND(accrued_interest, 2)),0) FROM fixed_deposits WHERE tenant_id = ? AND status IN ('active','matured')"), $gl(['fixed_deposit.interest_payable'], -1), 'fixed_deposit', $main('fixed_deposit.interest_payable')],
        ['Loan principal', $sum('SELECT COALESCE(SUM(principal_outstanding),0) FROM loans WHERE tenant_id = ?'), $gl(['loan.principal'], 1), 'loans', $main('loan.principal')],
        ['Loan interest receivable', $sum('SELECT COALESCE(SUM(accrued_interest),0) FROM loans WHERE tenant_id = ?'), $gl(['loan.interest_receivable'], 1), 'loans', $main('loan.interest_receivable')],
        ['Loan fees and penalties receivable', $sum('SELECT COALESCE(SUM(fees_outstanding + penalty_outstanding),0) FROM loans WHERE tenant_id = ?'), $gl(['loan.fees_receivable', 'loan.penalty_receivable'], 1), 'loans', $main('loan.fees_receivable')],
        ['Agent wallets', $sum('SELECT COALESCE(SUM(balance),0) FROM agent_wallets WHERE tenant_id = ?'), $gl(['agent.wallet', 'agent.receivable'], -1), 'agent', $main('agent.wallet')],
        ['Commission owed to agents', $sum("SELECT (SELECT COALESCE(SUM(IF(reversal_of_id IS NULL, commission_amount, -commission_amount)),0) FROM agent_commissions WHERE tenant_id = ?) - (SELECT COALESCE(SUM(IF(reversal_of_id IS NULL, amount, -amount)),0) FROM agent_transactions WHERE tenant_id = ? AND txn_type = 'commission')", [$t]), $gl(['agent.commission_payable'], -1), 'agent', $main('agent.commission_payable')],
        ['Payments through providers', $sum("SELECT COALESCE(SUM(IF(p.direction = 'collection', p.amount - p.provider_fee, -p.amount - p.provider_fee)),0) FROM payment_transactions p JOIN tenant_integrations i ON i.tenant_id = p.tenant_id AND i.id = p.integration_id JOIN payment_providers v ON v.id = i.provider_id AND v.code <> 'bank_manual' WHERE p.tenant_id = ? AND p.posted_at IS NOT NULL AND p.status <> 'reversed'"), $sum("SELECT COALESCE(SUM(l.debit - l.credit),0) FROM journal_lines l JOIN journal_entries j ON j.tenant_id = l.tenant_id AND j.id = l.journal_entry_id AND j.status = 'posted' AND j.source_type <> 'provider_settlement' WHERE l.tenant_id = ? AND l.subledger_type = 'provider'"), 'provider', $main('provider.settlement')],
        ['Cash in tills and vaults, and with collectors', $sum('SELECT COALESCE(SUM(balance),0) FROM cash_accounts WHERE tenant_id = ?'), gl_balance($t, $cash), 'cash', $cash[0] ?? $main('cash.vault')],
    ];
}

/**
 * Writes an entry made by hand and asks a second person to approve it. Returns the journal ID.
 * $h: branch, type, date, description, and optionally source. $lines as in post_journal(). $also lists control accounts that this entry may use.
 */
function submit_journal(int $t, array $day, array $h, array $lines, array $also = []): int
{
    $type = $h['type']; need(isset(HAND_ENTRIES[$type]), 'Choose the kind of entry.'); need(parse_date($h['date']) !== null && $h['date'] <= $day['business_date'], 'The entry date cannot be after the business date, ' . show_date($day['business_date']) . '.'); need($h['description'] !== '', 'Describe what the entry is for.');
    need(substr($h['date'], 0, 7) === substr($day['business_date'], 0, 7) || one('SELECT id FROM financial_periods WHERE tenant_id = ? AND start_date <= ? AND end_date >= ?', [$t, $h['date'], $h['date']]) !== null, 'No accounting period exists for ' . show_date($h['date']) . '. Add it on the Periods page first.');
    $hand = hand_accounts($t); $sum = '0'; need(count($lines) >= 2, 'An entry needs at least two lines.'); need(count($lines) <= 100, 'An entry can have at most 100 lines.');
    foreach ($lines as $l) { need(isset($hand[$l[1]]) || in_array($l[1], $also, true), 'Choose an account from the list on every line. Accounts that follow customer or cash records cannot be used by hand.'); need(bccomp($l[2], '0', 4) !== 0, 'Every line needs a debit or a credit.'); $sum = bcadd($sum, $l[2], 4); }
    need(bccomp($sum, '0', 4) === 0, 'Debits and credits differ by ' . money(ltrim($sum, '-'), $day['currency']) . '.');
    $id = post_journal($t, ['branch' => $h['branch'], 'date' => $h['date'], 'currency' => $day['currency'], 'source' => $h['source'] ?? 'journal', 'reference' => null, 'description' => $h['description'], 'type' => $type, 'wait' => true], $lines); $j = one('SELECT reference, (SELECT SUM(debit) FROM journal_lines WHERE tenant_id = e.tenant_id AND journal_entry_id = e.id) AS total FROM journal_entries e WHERE tenant_id = ? AND id = ?', [$t, $id]);
    request_approval($t, $h['branch'], 'journal.post', 'journal_entry', $id, bcadd($j['total'], '0', 4), $j['reference'] . ', ' . $h['description'], ['journal' => $id]); return $id;
}
/** Puts a waiting entry into the books. */
function post_waiting(int $t, array $day, int $id, int $approver): string
{
    $j = one("SELECT * FROM journal_entries WHERE tenant_id = ? AND id = ? AND status = 'pending_approval' FOR UPDATE", [$t, $id]); need($j !== null, 'This entry is no longer waiting.'); open_period($t, $j['entry_date'], $j['entry_type'] === 'adjustment');
    need(one('SELECT l.id FROM journal_lines l JOIN gl_accounts g ON g.tenant_id = l.tenant_id AND g.id = l.gl_account_id WHERE l.tenant_id = ? AND l.journal_entry_id = ? AND g.is_active = 0 LIMIT 1', [$t, $id]) === null, 'An account in this entry has been switched off.');
    q("UPDATE journal_entries SET status = 'posted', approved_by = ?, posted_by = ? WHERE tenant_id = ? AND id = ?", [$approver, $approver, $t, $id]); audit('journal.posted', 'success', ['branch_id' => $j['branch_id'], 'target_type' => 'journal_entry', 'target_id' => $id, 'after' => ['reference' => $j['reference'], 'type' => $j['entry_type'], 'date' => $j['entry_date']]]); return $j['reference'];
}
/** Why an entry cannot be reversed on the accounting pages, or null. */
function reversal_block(int $t, array $j): ?string
{
    if ($j['status'] !== 'posted') { return 'Only a posted entry can be reversed.'; } if ($j['reversal_of_id'] !== null) { return 'This entry is itself a reversal.'; } if ($j['entry_type'] === 'closing') { return 'A year-end closing entry stays as it is.'; }
    if (!isset(HAND_ENTRIES[$j['entry_type']])) { return 'This entry came from a transaction. Reverse the transaction itself, so that the customer or cash record changes too.'; }
    if (one('SELECT id FROM journal_entries WHERE tenant_id = ? AND reversal_of_id = ?', [$t, $j['id']]) !== null) { return 'This entry has already been reversed.'; }
    return one('SELECT l.id FROM journal_lines l JOIN gl_accounts g ON g.tenant_id = l.tenant_id AND g.id = l.gl_account_id WHERE l.tenant_id = ? AND l.journal_entry_id = ? AND g.is_active = 0 LIMIT 1', [$t, $j['id']]) !== null ? 'An account in this entry has been switched off. Switch it on first.' : null;
}

/** What stands in the way of closing a period, and what the accountant should look at: [blocks closing?, text]. */
function period_checks(int $t, array $p, string $today): array
{
    $r = [];
    if ($p['end_date'] >= $today) { $r[] = [true, 'The business date is still ' . show_date($today) . '. Close the business day of ' . show_date($p['end_date']) . ' first.']; }
    if (($x = one("SELECT name FROM financial_periods WHERE tenant_id = ? AND start_date < ? AND status <> 'closed' ORDER BY start_date LIMIT 1", [$t, $p['start_date']])) !== null) { $r[] = [true, $x['name'] . ' must be closed first.']; }
    if (($n = (int) q("SELECT COUNT(*) FROM journal_entries WHERE tenant_id = ? AND period_id = ? AND status IN ('draft','pending_approval')", [$t, $p['id']])->fetchColumn()) > 0) { $r[] = [true, $n === 1 ? 'One entry in this period still waits for approval.' : "$n entries in this period still wait for approval."]; }
    foreach (day_checks($t) as $c) { if (bccomp($c[1], $c[2], 4) !== 0) { $r[] = [true, $c[0] . ' do not agree with the ledger. Records: ' . money($c[1]) . ', ledger: ' . money($c[2]) . '.']; } }
    foreach (q("SELECT b.bank_name, b.account_number FROM bank_accounts b WHERE b.tenant_id = ? AND b.is_active = 1 AND NOT EXISTS (SELECT 1 FROM reconciliations r WHERE r.tenant_id = b.tenant_id AND r.bank_account_id = b.id AND r.status = 'approved' AND r.as_of_date >= ?) ORDER BY b.bank_name", [$t, $p['end_date']]) as $b) { $r[] = [false, $b['bank_name'] . ' ' . mask_account($b['account_number']) . ' has no approved reconciliation up to ' . show_date($p['end_date']) . '.']; }
    foreach (['cash.shortage' => 'Cash shortages', 'cash.overage' => 'Cash overages'] as $k => $l) { $v = gl_balance($t, mapped_accounts($t, $k)); if (bccomp($v, '0', 4) !== 0) { $r[] = [false, $l . ' of ' . money(ltrim($v, '-')) . ' have not been cleared.']; } }
    if (bccomp(gl_balance($t, mapped_accounts($t, 'loan.allowance')), '0', 4) > 0) { $r[] = [false, 'More loans have been written off than the loan loss allowance covers. Run the loan provisions.']; }
    if ((int) q("SELECT COUNT(*) FROM loans WHERE tenant_id = ? AND status IN ('active','in_arrears')", [$t])->fetchColumn() > 0 && one('SELECT id FROM loan_provisions WHERE tenant_id = ? AND financial_period_id = ? LIMIT 1', [$t, $p['id']]) === null) { $r[] = [false, 'Loan provisions have not been worked out in this period.']; }
    return $r;
}
/** Closes a period for good. Nothing can be posted in it afterwards. */
function close_period(int $t, array $p, string $today): void
{
    foreach (period_checks($t, $p, $today) as [$stop, $why]) { need(!$stop, $why); } need($p['status'] === 'closing', 'Stop ordinary entries first, then close.');
    q("UPDATE financial_periods SET status = 'closed', closed_by = ?, closed_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND id = ?", [$GLOBALS['kudixAccount']['id'], $t, $p['id']]); audit('period.closed', 'success', ['target_type' => 'financial_period', 'target_id' => $p['id'], 'after' => ['name' => $p['name'], 'end' => $p['end_date']]]);
}
/** Income and expense accounts brought to zero in each branch, with the result carried to retained earnings. Returns journal lines. */
function year_end_lines(int $t, string $end): array
{
    $lines = []; $result = [];
    foreach (q("SELECT l.branch_id, l.gl_account_id, SUM(l.debit - l.credit) AS net FROM journal_lines l JOIN journal_entries j ON j.tenant_id = l.tenant_id AND j.id = l.journal_entry_id AND j.status = 'posted' AND j.entry_date <= ? JOIN gl_accounts g ON g.tenant_id = l.tenant_id AND g.id = l.gl_account_id AND g.account_type IN ('income','expense') WHERE l.tenant_id = ? GROUP BY l.branch_id, l.gl_account_id HAVING net <> 0 ORDER BY l.branch_id, l.gl_account_id", [$end, $t]) as $x) { $b = (int) $x['branch_id']; $lines[] = [$b, (int) $x['gl_account_id'], bcmul($x['net'], '-1', 4), null, null, null]; $result[$b] = bcadd($result[$b] ?? '0', $x['net'], 4); }
    foreach ($result as $b => $n) { if (bccomp($n, '0', 4) !== 0) { $lines[] = [$b, gl_account($t, 'equity.retained_earnings', $end, $b), $n, null, null, null]; } } return $lines;
}
/** Year-end closing: posts the closing entry on the last day of the period and closes the period. */
function close_year(int $t, array $day, int $period, int $maker, int $approver): string
{
    $p = one('SELECT * FROM financial_periods WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $period]); need($p !== null && $p['status'] === 'closing', 'This period is no longer being closed.'); foreach (period_checks($t, $p, $day['business_date']) as [$stop, $why]) { need(!$stop, $why); }
    $lines = year_end_lines($t, $p['end_date']); need($lines !== [], 'There is no income or expense to close.'); foreach ($lines as $l) { need((bool) q('SELECT is_active FROM gl_accounts WHERE tenant_id = ? AND id = ?', [$t, $l[1]])->fetchColumn(), 'An income or expense account with a balance is switched off. Switch it on first.'); }
    $j = post_journal($t, ['branch' => (int) q('SELECT id FROM branches WHERE tenant_id = ? ORDER BY is_head_office DESC, id LIMIT 1', [$t])->fetchColumn(), 'date' => $p['end_date'], 'currency' => $day['currency'], 'source' => 'year_end', 'reference' => 'YE-' . str_replace('-', '', $p['end_date']), 'description' => 'Financial year closed on ' . $p['end_date'], 'type' => 'closing', 'maker' => $maker, 'approver' => $approver], $lines); close_period($t, $p, $day['business_date']); return (string) q('SELECT reference FROM journal_entries WHERE tenant_id = ? AND id = ?', [$t, $j])->fetchColumn();
}
/** First day of the financial year that holds a date: the day after the last year-end closing, or the first day in the books. */
function year_start(int $t, string $date): string
{
    $last = q("SELECT MAX(entry_date) FROM journal_entries WHERE tenant_id = ? AND entry_type = 'closing' AND status = 'posted' AND entry_date < ?", [$t, $date])->fetchColumn(); if ($last) { return (new DateTimeImmutable($last))->modify('+1 day')->format('Y-m-d'); }
    return (string) (q('SELECT MIN(start_date) FROM financial_periods WHERE tenant_id = ?', [$t])->fetchColumn() ?: substr($date, 0, 8) . '01');
}

/** Loan classes in force on a date, from the fewest days late to the most. */
function provision_rules(int $t, string $date): array { return q('SELECT * FROM loan_provision_rules WHERE tenant_id = ? AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) ORDER BY min_days_overdue', [$t, $date, $date])->fetchAll(); }
/**
 * Works out the allowance for each loan: principal still owed x the rate of its class. The ledger then needs only the change.
 * A finished or written-off loan needs no allowance, so what is left on it is taken back or, when the write-off was larger, charged.
 */
function provision_plan(int $t, string $date): array
{
    $rules = provision_rules($t, $date); if ($rules === []) { return []; } $r = [];
    foreach (q("SELECT l.id, l.loan_number, l.branch_id, l.customer_id, l.loan_product_id, l.status, l.days_overdue, l.principal_outstanding, c.display_name, COALESCE(h.held,0) AS held FROM loans l JOIN customers c ON c.tenant_id = l.tenant_id AND c.id = l.customer_id LEFT JOIN (SELECT x.subledger_id, SUM(x.credit - x.debit) AS held FROM journal_lines x JOIN journal_entries j ON j.tenant_id = x.tenant_id AND j.id = x.journal_entry_id AND j.status = 'posted' WHERE x.tenant_id = ? AND x.subledger_type = 'loan_allowance' GROUP BY x.subledger_id) h ON h.subledger_id = l.id WHERE l.tenant_id = ? AND (l.status IN ('active','in_arrears') OR COALESCE(h.held,0) <> 0) ORDER BY l.id", [$t, $t]) as $l) {
        $live = in_array($l['status'], ['active', 'in_arrears'], true); $c = null; foreach ($rules as $x) { if ((int) $l['days_overdue'] >= (int) $x['min_days_overdue']) { $c = $x; } }
        $need = $live ? money_round(bcdiv(bcmul($l['principal_outstanding'], (string) $c['provision_rate'], 12), '100', 12), 2) : '0.0000'; $r[] = $l + ['live' => $live, 'class' => $live ? $c['classification'] : ($l['status'] === 'written_off' ? 'Written off' : 'Finished'), 'rate' => $live ? $c['provision_rate'] : '0', 'need' => $need, 'change' => bcsub($need, $l['held'], 4)];
    }
    return $r;
}
/** Posts the change in the allowance and keeps the class and figures of every loan. */
function post_provisions(int $t, array $day, string $total, int $maker, int $approver): string
{
    $date = $day['business_date']; q('SELECT id FROM loans WHERE tenant_id = ? ORDER BY id FOR UPDATE', [$t])->fetchAll(); $plan = provision_plan($t, $date); $lines = []; $cost = []; $sum = '0'; foreach ($plan as $x) { $sum = bcadd($sum, $x['change'], 4); }
    need($plan !== [] && bccomp($sum, $total, 4) === 0, 'The loans have changed since this was prepared. Prepare the provisions again.'); $period = open_period($t, $date); $run = 1 + (int) q('SELECT COALESCE(MAX(run_number),0) FROM loan_provisions WHERE tenant_id = ? AND financial_period_id = ?', [$t, $period])->fetchColumn();
    foreach ($plan as $x) { if (bccomp($x['change'], '0', 4) === 0) { continue; } $b = (int) $x['branch_id']; $p = (int) $x['loan_product_id']; $lines[] = [$b, gl_account($t, 'loan.allowance', $date, $b, $p), bcmul($x['change'], '-1', 4), (int) $x['customer_id'], 'loan_allowance', (int) $x['id']]; $k = $b . ':' . gl_account($t, 'loan.impairment_expense', $date, $b, $p); $cost[$k] = bcadd($cost[$k] ?? '0', $x['change'], 4); }
    foreach ($cost as $k => $v) { [$b, $gl] = array_map('intval', explode(':', $k)); $lines[] = [$b, $gl, $v, null, null, null]; } $ref = 'LV-' . str_replace('-', '', $date) . '-' . $run;
    $j = $lines === [] ? null : post_journal($t, ['branch' => (int) q('SELECT id FROM branches WHERE tenant_id = ? ORDER BY is_head_office DESC, id LIMIT 1', [$t])->fetchColumn(), 'date' => $date, 'currency' => $day['currency'], 'source' => 'loan_provision', 'reference' => $ref, 'description' => 'Loan loss provisions on ' . $date, 'maker' => $maker, 'approver' => $approver], $lines);
    foreach ($plan as $x) { q('INSERT INTO loan_provisions (tenant_id, loan_id, financial_period_id, run_number, classification, days_overdue, exposure, provision_rate, provision_amount, journal_entry_id) VALUES (?,?,?,?,?,?,?,?,?,?)', [$t, $x['id'], $period, $run, $x['class'], $x['days_overdue'], $x['principal_outstanding'], $x['rate'], $x['need'], $j]); }
    audit('loan_provisions.posted', 'success', ['target_type' => 'financial_period', 'target_id' => $period, 'after' => ['run' => $run, 'change' => $sum, 'loans' => count($plan)]]); return $ref;
}

/** Adds to or takes from the interest a savings account has earned but not yet received. */
function correct_interest(int $t, array $day, int $account, string $amount, string $reason, int $maker, int $approver): string
{
    $a = lock_accounts($t, [$account])[$account]; need(in_array($a['status'], ['active', 'dormant', 'frozen'], true), 'This account is ' . $a['status'] . '.'); $new = bcadd($a['accrued_interest'], $amount, 10); need(bccomp($new, '0', 10) >= 0, 'The account has only ' . money($a['accrued_interest'], $day['currency']) . ' of unpaid interest. Interest already paid in is corrected with a charge or a reversal.');
    foreach ([$maker, $approver] as $who) { need(!is_own_customer($t, $who, (int) $a['customer_id']), 'Staff cannot correct their own account.'); } $b = (int) $a['branch_id']; $p = (int) $a['savings_product_id']; $date = $day['business_date']; $ref = tenant_number($t, 'receipt_ic', 'IC-'); $no = bcmul($amount, '-1', 4);
    // The ledger holds the rounded total of the branch, so the change is the difference between the rounded totals before and after.
    $gl = gl_account($t, 'savings.interest_payable', $date, $b, $p); $was = interest_groups($t, $date)["$b:$gl"]['owed'] ?? '0'; $gap = bcsub(money_round(bcadd($was, $amount, 10), 2), money_round($was, 2), 4); $j = post_journal($t, ['branch' => $b, 'date' => $date, 'currency' => $day['currency'], 'source' => 'savings_interest', 'reference' => $ref, 'description' => 'Interest correction ' . $a['account_number'], 'maker' => $maker, 'approver' => $approver], [[$b, gl_account($t, 'savings.interest_expense', $date, $b, $p), $gap, null, null, null, mb_substr($reason, 0, 255)], [$b, $gl, bcmul($gap, '-1', 4), (int) $a['customer_id'], 'savings_interest', $account]]);
    q('UPDATE savings_accounts SET accrued_interest = ? WHERE tenant_id = ? AND id = ?', [$new, $t, $account]); savings_event($t, $account, 'interest_corrected', $a['status'], $a['status'], mb_substr($ref . ': ' . (str_starts_with($no, '-') ? '+' : '-') . money(ltrim($amount, '-')) . ', ' . $reason, 0, 500)); audit('savings_interest.corrected', 'success', ['branch_id' => $b, 'target_type' => 'savings_account', 'target_id' => $account, 'reason' => $reason, 'before' => ['accrued' => $a['accrued_interest']], 'after' => ['accrued' => $new, 'journal' => $j, 'reference' => $ref]]); return $ref;
}
/** Cash that a collector has lost completely. It leaves the collector's balance and waits as a shortage. */
function lose_collector_cash(int $t, array $day, int $cash, string $amount, string $reason, int $maker, int $approver, int $request): string
{
    $c = lock_cash($t, $cash); need($c['cash_type'] === 'collector' && bccomp($c['balance'], $amount, 4) === 0, 'The collector\'s balance has changed. Ask again.'); need(!in_array((int) $c['custodian_user_id'], [$maker, $approver], true), 'You cannot decide about your own cash.'); need(waiting_remittance($t, $cash) === null, 'A cash handover of this collector is waiting. Finish or cancel it first.'); $b = (int) $c['branch_id']; $ref = tenant_number($t, 'receipt_cl', 'CL-');
    $j = post_journal($t, ['branch' => $b, 'date' => $day['business_date'], 'currency' => $day['currency'], 'source' => 'cash', 'reference' => $ref, 'description' => 'Collection cash lost, ' . $c['name'], 'maker' => $maker, 'approver' => $approver], [[$b, gl_account($t, 'cash.shortage', $day['business_date'], $b), $amount, null, 'approval_request', $request], [$b, (int) $c['gl_account_id'], bcmul($amount, '-1', 4), null, 'cash_account', $cash]]);
    move_cash($t, $c, null, 'out', $amount, ['journal' => $j, 'date' => $day['business_date'], 'type' => 'shortage', 'source' => 'approval_request', 'reference' => $ref, 'notes' => mb_substr($reason, 0, 500), 'maker' => $maker, 'approver' => $approver]); audit('collector_cash.lost', 'success', ['branch_id' => $b, 'target_type' => 'cash_account', 'target_id' => $cash, 'reason' => $reason, 'after' => ['amount' => $amount, 'reference' => $ref]]); return $ref;
}

/** The branches a report covers: [condition on l.branch_id, values, branches to choose from, chosen branch or 0]. */
function report_branches(int $t, string $scope): array
{
    if ($scope === 'own') { $scope = 'branch'; } [$w, $p] = branch_filter($scope, 'id'); $list = array_column(q("SELECT id, name FROM branches WHERE tenant_id = ? AND $w ORDER BY is_head_office DESC, name", [$t, ...$p])->fetchAll(), 'name', 'id'); $id = (int) input('branch', 20, $_GET); if (count($list) === 1) { $id = (int) array_key_first($list); }
    return isset($list[$id]) ? ['l.branch_id = ?', [$id], $list, $id] : [...branch_filter($scope, 'l.branch_id'), $list, 0];
}
function branch_choice(array $list, int $id): string { return count($list) > 1 ? choice('branch', 'Branch', ['' => 'All branches'] + $list, $id ?: '') : ''; }
/** The debit and credit lines of a journal as a table. */
function journal_table(int $t, int $id): string
{
    $rows = q('SELECT l.*, g.code, g.name, b.name AS branch FROM journal_lines l JOIN gl_accounts g ON g.tenant_id = l.tenant_id AND g.id = l.gl_account_id JOIN branches b ON b.tenant_id = l.tenant_id AND b.id = l.branch_id WHERE l.tenant_id = ? AND l.journal_entry_id = ? ORDER BY l.line_no', [$t, $id])->fetchAll(); $d = $c = '0'; $many = count(array_unique(array_column($rows, 'branch_id'))) > 1; $h = '';
    foreach ($rows as $l) { $d = bcadd($d, $l['debit'], 4); $c = bcadd($c, $l['credit'], 4); $n = e($l['code'] . ' ' . $l['name']); $h .= '<tr><td>' . (can('journals.view') ? '<a href="ledger.php?id=' . $l['gl_account_id'] . '">' . $n . '</a>' : $n) . ($l['narration'] !== null ? '<br><small>' . e($l['narration']) . '</small>' : '') . '</td>' . ($many ? '<td>' . e($l['branch']) . '</td>' : '') . '<td class="k-num">' . (bccomp($l['debit'], '0', 4) > 0 ? e(money($l['debit'])) : '') . '</td><td class="k-num">' . (bccomp($l['credit'], '0', 4) > 0 ? e(money($l['credit'])) : '') . '</td></tr>'; }
    return '<div class="table-responsive"><table class="table"><thead><tr><th>Account</th>' . ($many ? '<th>Branch</th>' : '') . '<th class="k-num">Debit</th><th class="k-num">Credit</th></tr></thead><tbody>' . $h . '</tbody><tfoot><tr><th' . ($many ? ' colspan="2"' : '') . '>Total</th><th class="k-num">' . e(money($d)) . '</th><th class="k-num">' . e(money($c)) . '</th></tr></tfoot></table></div>';
}
/** Notes an export and sends the file. */
function export_csv(int $t, string $code, array $filters, array $about, array $head, array $rows): never
{
    global $db; $me = $GLOBALS['kudixAccount']; $db->beginTransaction(); q('INSERT INTO export_logs (tenant_id, user_id, report_code, format, filters, row_count, ip_address) VALUES (?,?,?,?,?,?,?)', [$t, $me['id'], $code, 'xlsx', json_encode($filters), count($rows), client_ip()]); audit($code . '.exported', 'success', ['target_type' => 'report', 'target_id' => $code, 'after' => $filters]); $db->commit();
    send_excel(str_replace('_', '-', $code), [$me['tenant_name'], ...$about], $head, $rows);
}
// KUDIX:BLOCK ACCOUNTING END

// KUDIX:BLOCK DEPOSITS START
// Fixed deposits: interest, opening, daily accrual, maturity, payout, renewal, early withdrawal and reversal.
//
//  * A deposit keeps its own copy of the product's terms. Later product changes affect new deposits only.
//  * Interest is worked out for whole days from the start date, never past the maturity date. The figure so far is kept to
//    ten decimals; the ledger holds it rounded, deposit by deposit, so a payout always equals what the ledger owes.
//  * Taking money out early earns the product's lower rate for the days held. The rest of the interest is given up. Principal is never reduced.
//  * A second person approves every opening, payout, renewal, early withdrawal and reversal.
//  * Lock order: savings accounts first, then the deposit.

const DEPOSIT_METHODS = ['simple' => 'Simple: on the amount deposited', 'compound' => 'Compound: interest is added and earns too'];
const DEPOSIT_COMPOUNDING = ['monthly' => 'Every month', 'quarterly' => 'Every three months', 'semiannual' => 'Every six months', 'annual' => 'Every year'];
const DEPOSIT_INSTRUCTIONS = ['payout' => 'Pay out principal and interest', 'renew_principal' => 'Renew the principal and pay out the interest', 'renew_all' => 'Renew principal and interest together'];
const DEPOSIT_EVENTS = ['opening' => 'Opened', 'interest_accrual' => 'Interest earned', 'maturity_payout' => 'Paid out', 'renewal' => 'Renewed', 'early_withdrawal' => 'Withdrawn early'];
const DEPOSIT_ACTIONS = ['fixed_deposit.open', 'fixed_deposit.payout', 'fixed_deposit.break', 'fixed_deposit.renew'];

function deposit_filter(string $scope): array { $me = (int) $GLOBALS['kudixAccount']['id']; return $scope === 'own' ? ['(d.opened_by = ? OR c.assigned_officer_id = ?)', [$me, $me]] : branch_filter($scope, 'd.branch_id'); }
function day_gap(string $from, string $to): int { return (int) (new DateTimeImmutable($from))->diff(new DateTimeImmutable($to))->format('%r%a'); }
function day_after(string $date, int $n = 1): string { return (new DateTimeImmutable($date))->modify("+$n days")->format('Y-m-d'); }
/** The same day $n months later, or the last day of a shorter month. */
function month_after(string $date, int $n): string { $d = new DateTimeImmutable($date); $m = $d->modify('first day of this month')->modify("+$n months"); return $m->setDate((int) $m->format('Y'), (int) $m->format('n'), min((int) $d->format('j'), (int) $m->format('t')))->format('Y-m-d'); }
/** Interest from the start date up to a date, unrounded. $x holds interest_method, compounding_frequency and day_count. */
function deposit_interest(array $x, string $principal, string $rate, string $start, string $to): string
{
    if ($to <= $start) { return '0.0000000000'; } $year = bcmul('100', (string) $x['day_count'], 0); $part = static fn(string $base, int $days): string => bcdiv(bcmul(bcmul($base, $rate, 16), (string) $days, 16), $year, 16);
    $step = $x['interest_method'] === 'compound' ? (['monthly' => 1, 'quarterly' => 3, 'semiannual' => 6, 'annual' => 12][$x['compounding_frequency']] ?? 0) : 0; $base = $principal; $at = $start;
    for ($i = 1; $step > 0 && ($next = month_after($start, $i * $step)) < $to; $i++) { $base = bcadd($base, $part($base, day_gap($at, $next)), 16); $at = $next; }
    return bcadd(bcsub(bcadd($base, $part($base, day_gap($at, $to)), 16), $principal, 16), '0', 10);
}
/** The rules of a product that a deposit keeps for its whole life. */
function deposit_terms(array $p): array { return array_intersect_key($p, array_flip(['code', 'name', 'interest_rate', 'interest_method', 'compounding_frequency', 'day_count', 'early_withdrawal_allowed', 'early_withdrawal_rate'])); }
/** Checks an amount and term against the product. */
function check_deposit_terms(int $t, array $p, int $branch, string $amount, int $days, string $cur): void
{
    need((bool) $p['is_active'], 'The product ' . $p['name'] . ' is no longer offered.'); $at = array_map('intval', q('SELECT branch_id FROM product_branches WHERE tenant_id = ? AND fixed_deposit_product_id = ?', [$t, $p['id']])->fetchAll(PDO::FETCH_COLUMN)); need($at === [] || in_array($branch, $at, true), 'This product is not offered at that branch.');
    need(bccomp($amount, '0', 4) > 0 && bccomp($amount, $p['min_amount'], 4) >= 0, 'The smallest deposit for this product is ' . money($p['min_amount'], $cur) . '.'); need($p['max_amount'] === null || bccomp($amount, $p['max_amount'], 4) <= 0, 'The largest deposit for this product is ' . money($p['max_amount'] ?? '0', $cur) . '.');
    need($days >= (int) $p['min_term_days'] && $days <= (int) $p['max_term_days'], 'The term for this product is ' . number_format((int) $p['min_term_days']) . ' to ' . number_format((int) $p['max_term_days']) . ' days.');
}
function lock_deposit(int $t, int $id): array
{
    $d = one('SELECT * FROM fixed_deposits WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($d !== null, 'That deposit was not found.');
    $d['terms'] = json_decode($d['terms_snapshot'], true); $d['customer'] = one('SELECT * FROM customers WHERE tenant_id = ? AND id = ?', [$t, $d['customer_id']]); return $d;
}
/** A request about this deposit that has not been finished. */
function deposit_request(int $t, int $id, bool $lock = false): ?array { return one("SELECT * FROM approval_requests WHERE tenant_id = ? AND subject_type = 'fixed_deposit' AND subject_id = ? AND status IN ('pending','approved') AND action_code IN ('" . implode("','", DEPOSIT_ACTIONS) . "') ORDER BY id DESC LIMIT 1" . ($lock ? ' FOR UPDATE' : ''), [$t, $id]); }
/** What the customer receives today: principal, interest earned so far, interest paid, and interest given up when the deposit is broken early. */
function deposit_figures(array $d, string $date, int $dec): array
{
    $early = $d['status'] === 'active' && $d['maturity_date'] > $date; $earned = money_round($d['accrued_interest'], $dec); $pays = $earned;
    if ($early) { $pays = money_round(deposit_interest($d['terms'], $d['principal'], (string) ($d['terms']['early_withdrawal_rate'] ?? '0'), $d['start_date'], $date), $dec); if (bccomp($pays, $earned, 4) > 0) { $pays = $earned; } }
    return ['early' => $early, 'principal' => $d['principal'], 'earned' => $earned, 'interest' => $pays, 'given_up' => bcsub($earned, $pays, 4), 'total' => bcadd($d['principal'], $pays, 4)];
}
function deposit_gl(int $t, array $d, string $key, string $date): int { return gl_account($t, 'fixed_deposit.' . $key, $date, (int) $d['branch_id'], (int) $d['fixed_deposit_product_id']); }
/** One journal line of a deposit. */
function deposit_line(int $t, array $d, string $key, string $date, string $amount): array { return [(int) $d['branch_id'], deposit_gl($t, $d, $key, $date), $amount, (int) $d['customer_id'], ['control' => 'fixed_deposit', 'interest_payable' => 'fixed_deposit_interest'][$key] ?? null, $key === 'penalty_income' ? null : (int) $d['id']]; }
/** Everyone who touches a deposit must be someone other than its owner. */
function need_other_owner(int $t, array $d, ?int $maker = null): void { foreach (array_filter([$maker, (int) $GLOBALS['kudixAccount']['id']]) as $who) { need(!is_own_customer($t, $who, (int) $d['customer_id']), 'Staff cannot handle their own deposit. Ask a colleague.'); } }
/** A savings account of the same customer that can take part. */
function deposit_savings(int $t, array $accounts, int $id, array $d, bool $out): array
{
    $a = $accounts[$id] ?? null; need($a !== null && (int) $a['customer_id'] === (int) $d['customer_id'], 'Choose a savings account of this customer.'); need(in_array($a['status'], $out ? ['active'] : ['active', 'dormant'], true), 'Savings account ' . $a['account_number'] . ' is ' . $a['status'] . '.');
    need(closing_request($t, $id) === null, 'Savings account ' . $a['account_number'] . ' is being closed.'); return $a;
}
/** Records a posted event. $x: ref, date, type, amount, principal, interest, penalty, journal, maker, approver, notes, reversal_of, reason. */
function deposit_event(int $t, array $d, array $x): void
{
    q("INSERT INTO fixed_deposit_events (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, fixed_deposit_id, event_type, principal_amount, interest_amount, penalty_amount) VALUES (?,?,?,?,?,?, 'posted', 'branch', ?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [$t, $d['branch_id'], $x['ref'], $x['date'], $d['currency'], $x['amount'], $x['journal'], $x['reversal_of'] ?? null, $x['reason'] ?? null, $x['maker'], $x['approver'] ?? null, isset($x['approver']) ? gmdate('Y-m-d H:i:s') : null, $GLOBALS['kudixAccount']['id'] ?? null, $x['notes'] ?? null, $d['id'], $x['type'], $x['principal'] ?? '0', $x['interest'] ?? '0', $x['penalty'] ?? '0']);
}
/**
 * Moves the customer's money and writes the journal. Returns [receipt, journal ID].
 * $amount is what the customer pays in ($in) or receives. $method: 'savings' with $account, or 'cash' with $till.
 */
function deposit_money(int $t, array $day, array $d, string $prefix, bool $in, string $amount, string $method, array &$accounts, int $account, ?array $till, int $branch, array $lines, int $maker, ?int $approver, string $notes, string $about): array
{
    $date = $day['business_date'];
    if (bccomp($amount, '0', 4) > 0 && $method === 'savings') {
        $ref = post_receipt($t, $day, $accounts, [[$account, 'fixed_deposit', $in ? 'debit' : 'credit', $amount, null]], null, ['prefix' => $prefix, 'branch' => $branch, 'notes' => $notes, 'maker' => $maker, 'approver' => $approver, 'lines' => $lines]);
        return [$ref, (int) q('SELECT journal_entry_id FROM savings_transactions WHERE tenant_id = ? AND reference = ?', [$t, $ref])->fetchColumn()];
    }
    $cash = bccomp($amount, '0', 4) > 0; need(!$cash || $till !== null, 'Open your till first.'); $ref = tenant_number($t, 'receipt_' . strtolower($prefix), $prefix . '-'); if ($cash) { $lines[] = [(int) $till['cash']['branch_id'], (int) $till['cash']['gl_account_id'], $in ? $amount : '-' . $amount, (int) $d['customer_id'], 'cash_account', (int) $till['cash']['id']]; }
    $j = post_journal($t, ['branch' => $branch, 'date' => $date, 'currency' => $d['currency'], 'source' => 'fixed_deposit', 'reference' => $ref, 'description' => $about . ' ' . $d['deposit_number'] . ' ' . $d['customer']['display_name'], 'maker' => $maker, 'approver' => $approver], $lines);
    if ($cash) { move_cash($t, $till['cash'], $till['session'], $in ? 'in' : 'out', $amount, ['journal' => $j, 'date' => $date, 'type' => 'fixed_deposit', 'source' => 'fixed_deposit', 'reference' => $ref, 'customer' => (int) $d['customer_id'], 'maker' => $maker, 'approver' => $approver]); }
    return [$ref, $j];
}

/** Takes the money of an approved deposit and starts it. */
function start_deposit(int $t, array $day, array $request, ?array $till, int $branch): string
{
    $x = json_decode($request['payload'], true); $accounts = $x['method'] === 'savings' ? lock_accounts($t, [(int) $x['account']]) : []; $d = lock_deposit($t, (int) $request['subject_id']); $maker = (int) $request['requested_by']; $date = $day['business_date']; need($d['status'] === 'pending', 'This deposit is already ' . $d['status'] . '.');
    need_other_owner($t, $d, $maker); need($d['customer']['status'] === 'active' && (!$day['require_kyc_approval'] || $d['customer']['kyc_status'] === 'approved'), 'The customer is not active or their KYC is no longer approved.'); need($day['allow_interbranch'] || $branch === (int) $d['branch_id'], 'Your institution allows transactions only at the deposit\'s own branch.');
    $signed = ''; if ($x['method'] === 'savings') { $a = deposit_savings($t, $accounts, (int) $x['account'], $d, true); $signed = check_signers($t, $a, $x['signers'] ?? []); need(empty((json_decode((string) $a['product']['closure_rules'], true) ?: [])['locked_until_target']) || ($a['target_date'] !== null && $a['target_date'] <= $date), 'That savings account pays out only from its target date.'); need(bccomp(available($a), $d['principal'], 4) >= 0, 'The savings account has ' . money(available($a), $d['currency']) . ' available.'); }
    request_done($t, (int) $request['id']); $approver = approver_of($t, (int) $request['id']); $end = day_after($date, (int) $d['term_days']);
    [$ref, $j] = deposit_money($t, $day, $d, 'FO', true, $d['principal'], $x['method'], $accounts, (int) ($x['account'] ?? 0), $till, $branch, [deposit_line($t, $d, 'control', $date, '-' . $d['principal'])], $maker, $approver, 'Fixed deposit ' . $d['deposit_number'] . ($signed !== '' ? '. ' . $signed : ''), 'Fixed deposit opened');
    $interest = money_round(deposit_interest($d['terms'], $d['principal'], $d['interest_rate'], $date, $end), (int) $day['currency_decimals']); q("UPDATE fixed_deposits SET status = 'active', start_date = ?, maturity_date = ?, expected_interest = ? WHERE tenant_id = ? AND id = ?", [$date, $end, $interest, $t, $d['id']]);
    deposit_event($t, $d, ['ref' => $ref, 'date' => $date, 'type' => 'opening', 'amount' => $d['principal'], 'principal' => $d['principal'], 'journal' => $j, 'maker' => $maker, 'approver' => $approver, 'notes' => $x['method'] === 'savings' ? 'From savings' : 'Cash']);
    audit('fixed_deposit.opened', 'success', ['branch_id' => $d['branch_id'], 'target_type' => 'fixed_deposit', 'target_id' => $d['id'], 'after' => ['number' => $d['deposit_number'], 'amount' => $d['principal'], 'matures' => $end, 'interest' => $interest, 'receipt' => $ref, 'journal' => $j]]);
    tell_customer($t, 'deposit.opened', (int) $d['customer_id'], ['amount' => money($d['principal'], $d['currency']), 'deposit' => $d['deposit_number'], 'maturity' => show_date($end), 'interest' => money($interest, $d['currency'])], $ref); return $ref;
}
/** Pays out a matured deposit, or breaks a running one. The approved amount must still be right. */
function pay_deposit(int $t, array $day, array $request, ?array $till, int $branch): string
{
    $x = json_decode($request['payload'], true); $accounts = $x['method'] === 'savings' ? lock_accounts($t, [(int) $x['account']]) : []; $d = lock_deposit($t, (int) $request['subject_id']); $maker = (int) $request['requested_by']; $date = $day['business_date']; $break = $request['action_code'] === 'fixed_deposit.break';
    need_other_owner($t, $d, $maker); need($d['status'] === ($break ? 'active' : 'matured'), 'This deposit is ' . str_replace('_', ' ', $d['status']) . '.'); need(!$break || !empty($d['terms']['early_withdrawal_allowed']), 'This deposit cannot be taken out before it matures.'); need($day['allow_interbranch'] || $branch === (int) $d['branch_id'], 'Your institution allows transactions only at the deposit\'s own branch.');
    $f = deposit_figures($d, $date, (int) $day['currency_decimals']); need(bccomp($f['total'], $request['amount'], 4) === 0, 'The amount has changed since this was requested. Ask again.'); if ($x['method'] === 'savings') { deposit_savings($t, $accounts, (int) $x['account'], $d, false); }
    request_done($t, (int) $request['id']); $approver = approver_of($t, (int) $request['id']); $lines = [deposit_line($t, $d, 'control', $date, $d['principal']), deposit_line($t, $d, 'interest_payable', $date, $f['earned']), deposit_line($t, $d, 'penalty_income', $date, bcmul($f['given_up'], '-1', 4))];
    [$ref, $j] = deposit_money($t, $day, $d, $break ? 'FB' : 'FP', false, $f['total'], $x['method'], $accounts, (int) ($x['account'] ?? 0), $till, $branch, $lines, $maker, $approver, 'Fixed deposit ' . $d['deposit_number'] . ($break ? ', taken out early' : ', matured'), $break ? 'Fixed deposit withdrawn early' : 'Fixed deposit paid out');
    q('UPDATE fixed_deposits SET status = ?, closed_on = ?, accrued_interest = 0 WHERE tenant_id = ? AND id = ?', [$break ? 'broken' : 'paid_out', $date, $t, $d['id']]);
    deposit_event($t, $d, ['ref' => $ref, 'date' => $date, 'type' => $break ? 'early_withdrawal' : 'maturity_payout', 'amount' => $f['total'], 'principal' => $d['principal'], 'interest' => $f['earned'], 'penalty' => $f['given_up'], 'journal' => $j, 'maker' => $maker, 'approver' => $approver, 'notes' => mb_substr(($x['method'] === 'savings' ? 'To savings' : 'Cash') . (!empty($x['reason']) ? '. ' . $x['reason'] : ''), 0, 500)]);
    audit($break ? 'fixed_deposit.broken' : 'fixed_deposit.paid_out', 'success', ['branch_id' => $d['branch_id'], 'target_type' => 'fixed_deposit', 'target_id' => $d['id'], 'reason' => $x['reason'] ?? null, 'after' => ['receipt' => $ref, 'journal' => $j] + $f]);
    tell_customer($t, 'deposit.paid', (int) $d['customer_id'], ['amount' => money($f['total'], $d['currency']), 'deposit' => $d['deposit_number'], 'receipt' => $ref], $ref); return $ref;
}
/** What a renewal would look like today under the product's present terms: [product, principal, start, interest paid out]. */
function renewal_plan(int $t, array $d, string $how, string $today, int $dec): array
{
    $p = one('SELECT * FROM fixed_deposit_products WHERE tenant_id = ? AND id = ?', [$t, $d['fixed_deposit_product_id']]); $interest = money_round($d['accrued_interest'], $dec); $principal = $how === 'renew_all' ? bcadd($d['principal'], $interest, 4) : $d['principal']; $days = (int) $d['term_days'];
    // The customer's own instruction runs on without a gap. A change of mind after maturity starts today.
    $start = $d['maturity_instruction'] !== 'payout' && day_after($d['maturity_date'], $days) > $today ? $d['maturity_date'] : $today; check_deposit_terms($t, $p, (int) $d['branch_id'], $principal, $days, $d['currency']);
    return ['product' => $p, 'principal' => $principal, 'start' => $start, 'end' => day_after($start, $days), 'paid' => $how === 'renew_all' ? '0.0000' : $interest, 'interest' => $interest, 'expected' => money_round(deposit_interest($p, $principal, $p['interest_rate'], $start, day_after($start, $days)), $dec)];
}
/** Closes a matured deposit and opens the next one from it. Returns the receipt. */
function renew_deposit(int $t, array $day, array $request, int $branch): string
{
    $x = json_decode($request['payload'], true); $accounts = !empty($x['account']) ? lock_accounts($t, [(int) $x['account']]) : []; $d = lock_deposit($t, (int) $request['subject_id']); $maker = (int) $request['requested_by']; $date = $day['business_date']; need_other_owner($t, $d, $maker); need($d['status'] === 'matured', 'This deposit is ' . str_replace('_', ' ', $d['status']) . '.');
    $r = renewal_plan($t, $d, $x['how'], $date, (int) $day['currency_decimals']); need(bccomp($r['principal'], $request['amount'], 4) === 0 && bccomp((string) $x['rate'], (string) $r['product']['interest_rate'], 6) === 0, 'The terms have changed since this was requested. Ask again.'); $pays = bccomp($r['paid'], '0', 4) > 0; if ($pays) { deposit_savings($t, $accounts, (int) $x['account'], $d, false); }
    request_done($t, (int) $request['id']); $approver = approver_of($t, (int) $request['id']); $p = $r['product'];
    q("INSERT INTO fixed_deposits (tenant_id, branch_id, deposit_number, customer_id, fixed_deposit_product_id, currency, principal, interest_rate, term_days, terms_snapshot, start_date, maturity_date, expected_interest, maturity_instruction, payout_account_id, status, renewed_from_id, opened_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'active', ?, ?)", [$t, $d['branch_id'], tenant_number($t, 'fixed_deposit', 'FD-'), $d['customer_id'], $p['id'], $d['currency'], $r['principal'], $p['interest_rate'], $d['term_days'], json_encode(deposit_terms($p), JSON_THROW_ON_ERROR), $r['start'], $r['end'], $r['expected'], $x['how'], $d['payout_account_id'] ?? ($x['account'] ?: null), $d['id'], $maker]);
    $new = lock_deposit($t, (int) $GLOBALS['db']->lastInsertId()); $lines = [deposit_line($t, $d, 'control', $date, $d['principal']), deposit_line($t, $d, 'interest_payable', $date, $r['interest']), deposit_line($t, $new, 'control', $date, '-' . $r['principal'])];
    [$ref, $j] = deposit_money($t, $day, $d, 'FR', false, $r['paid'], 'savings', $accounts, (int) ($x['account'] ?? 0), null, $branch, $lines, $maker, $approver, 'Interest of fixed deposit ' . $d['deposit_number'], 'Fixed deposit renewed'); $note = ['ref' => $ref, 'date' => $date, 'journal' => $j, 'maker' => $maker, 'approver' => $approver];
    q("UPDATE fixed_deposits SET status = 'renewed', closed_on = ?, accrued_interest = 0 WHERE tenant_id = ? AND id = ?", [$date, $t, $d['id']]); deposit_event($t, $d, $note + ['type' => 'renewal', 'amount' => bcadd($d['principal'], $r['interest'], 4), 'principal' => $d['principal'], 'interest' => $r['interest'], 'notes' => 'Continued as ' . $new['deposit_number']]); deposit_event($t, $new, ['ref' => $ref . '-2', 'type' => 'opening', 'amount' => $r['principal'], 'principal' => $r['principal'], 'notes' => 'Renewed from ' . $d['deposit_number']] + $note);
    audit('fixed_deposit.renewed', 'success', ['branch_id' => $d['branch_id'], 'target_type' => 'fixed_deposit', 'target_id' => $d['id'], 'after' => ['receipt' => $ref, 'journal' => $j, 'new_deposit' => $new['deposit_number'], 'principal' => $r['principal'], 'interest_paid' => $r['paid'], 'matures' => $r['end']]]);
    tell_customer($t, 'deposit.opened', (int) $d['customer_id'], ['amount' => money($r['principal'], $d['currency']), 'deposit' => $new['deposit_number'], 'maturity' => show_date($r['end']), 'interest' => money($r['expected'], $d['currency'])], $ref); return $ref;
}
/** Why an event cannot be reversed, or null. */
function deposit_reversal_block(int $t, array $e, array $d): ?string
{
    if ($e['status'] !== 'posted' || $e['reversal_of_id'] !== null) { return 'This has already been reversed.'; } $earned = static fn(int $id): bool => one("SELECT id FROM fixed_deposit_events WHERE tenant_id = ? AND fixed_deposit_id = ? AND event_type = 'interest_accrual' LIMIT 1", [$t, $id]) !== null;
    if ($e['event_type'] === 'opening') { return $d['renewed_from_id'] !== null ? 'Reverse the renewal on the earlier deposit instead.' : ($d['status'] !== 'active' ? 'This deposit is ' . str_replace('_', ' ', $d['status']) . '.' : ($earned((int) $d['id']) ? 'This deposit has earned interest, so its opening cannot be reversed. Take the money out early instead.' : null)); }
    if ($e['event_type'] === 'renewal') { $n = one('SELECT id, status FROM fixed_deposits WHERE tenant_id = ? AND renewed_from_id = ? ORDER BY id DESC LIMIT 1', [$t, $d['id']]); return $d['status'] !== 'renewed' || $n === null || $n['status'] !== 'active' || $earned((int) $n['id']) ? 'The new deposit has moved on, so the renewal cannot be reversed.' : null; }
    return in_array($e['event_type'], ['maturity_payout', 'early_withdrawal'], true) ? (in_array($d['status'], ['paid_out', 'broken'], true) ? null : 'This deposit is ' . str_replace('_', ' ', $d['status']) . '.') : 'Interest is corrected at the payout.';
}
function reverse_deposit(int $t, array $day, string $ref, string $reason, int $maker, int $approver): string
{
    $find = static fn(): ?array => one('SELECT * FROM fixed_deposit_events WHERE tenant_id = ? AND reference = ?', [$t, $ref]); $e = $find(); need($e !== null, 'That receipt was not found.'); $row = one("SELECT * FROM cash_transactions WHERE tenant_id = ? AND source_type = 'fixed_deposit' AND source_reference = ?", [$t, $ref]); $cash = $s = null; $date = $day['business_date'];
    if ($row !== null) { $cash = lock_cash($t, (int) $row['cash_account_id']); $s = till_session($t, (int) $cash['id']); need($s !== null && $s['business_date'] === $date, $cash['name'] . ' must be open, because the cash goes back through the same till.'); } $saved = one('SELECT savings_account_id FROM savings_transactions WHERE tenant_id = ? AND transfer_group = ?', [$t, $ref]); if ($saved !== null) { lock_accounts($t, [(int) $saved['savings_account_id']]); }
    $d = lock_deposit($t, (int) $e['fixed_deposit_id']); $e = $find(); $stop = deposit_reversal_block($t, $e, $d); need($stop === null, (string) $stop); need_other_owner($t, $d, $maker);
    if ($saved !== null) { $new = reverse_receipt($t, $day, $ref, $reason, $maker, $approver, true); $j = (int) q('SELECT journal_entry_id FROM savings_transactions WHERE tenant_id = ? AND reference = ?', [$t, $new])->fetchColumn(); }
    else { $new = tenant_number($t, 'receipt_rv', 'RV-'); $j = reverse_journal($t, (int) $e['journal_entry_id'], $date, $new, $reason, $maker, $approver); if ($row !== null) { move_cash($t, $cash, $s, $row['direction'] === 'in' ? 'out' : 'in', $row['amount'], ['journal' => $j, 'date' => $date, 'type' => 'fixed_deposit', 'source' => 'fixed_deposit', 'reference' => $new, 'customer' => (int) $d['customer_id'], 'maker' => $maker, 'approver' => $approver, 'reversal_of' => (int) $row['id'], 'reason' => $reason]); } }
    $rows = q('SELECT * FROM fixed_deposit_events WHERE tenant_id = ? AND journal_entry_id = ? ORDER BY id', [$t, $e['journal_entry_id']])->fetchAll();
    foreach ($rows as $n => $r) { deposit_event($t, ['id' => $r['fixed_deposit_id']] + $d, ['ref' => $n === 0 ? $new : $new . '-' . ($n + 1), 'date' => $date, 'type' => $r['event_type'], 'amount' => $r['amount'], 'principal' => $r['principal_amount'], 'interest' => $r['interest_amount'], 'penalty' => $r['penalty_amount'], 'journal' => $j, 'maker' => $maker, 'approver' => $approver, 'notes' => 'Reversal of ' . $r['reference'], 'reversal_of' => (int) $r['id'], 'reason' => $reason]); q("UPDATE fixed_deposit_events SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $r['id']]); }
    if ($e['event_type'] === 'opening') { q("UPDATE fixed_deposits SET status = 'cancelled', closed_on = ? WHERE tenant_id = ? AND id = ?", [$date, $t, $d['id']]); }
    else {
        if ($e['event_type'] === 'renewal') { q("UPDATE fixed_deposits SET status = 'cancelled', closed_on = ? WHERE tenant_id = ? AND renewed_from_id = ? AND status = 'active'", [$date, $t, $d['id']]); }
        $upto = min($e['txn_date'], $d['maturity_date']); q('UPDATE fixed_deposits SET status = ?, closed_on = NULL, accrued_interest = ? WHERE tenant_id = ? AND id = ?', [$e['event_type'] === 'early_withdrawal' ? 'active' : 'matured', deposit_interest($d['terms'], $d['principal'], $d['interest_rate'], $d['start_date'], $upto), $t, $d['id']]);
    }
    tell_cancelled($t, $ref, $new, [[$d['customer_id'], money($e['amount'], $d['currency']), $d['deposit_number']]]);
    audit('fixed_deposit.reversed', 'success', ['branch_id' => $d['branch_id'], 'target_type' => 'fixed_deposit', 'target_id' => $d['id'], 'reason' => $reason, 'after' => ['receipt' => $ref, 'reversal' => $new, 'journal' => $j]]); return $new;
}

/** One day's interest for every running deposit, with one journal for all of them. Safe to repeat: only the change since the last time is posted. */
function accrue_deposits(int $t, array $day, string $date): int
{
    $dec = (int) $day['currency_decimals']; $lines = []; $events = []; $n = 0; $set = [];
    foreach (q("SELECT id, branch_id, fixed_deposit_product_id, customer_id, principal, interest_rate, terms_snapshot, start_date, maturity_date, accrued_interest FROM fixed_deposits WHERE tenant_id = ? AND status = 'active' AND start_date <= ? ORDER BY id FOR UPDATE", [$t, $date])->fetchAll() as $d) {
        $now = deposit_interest(json_decode($d['terms_snapshot'], true), $d['principal'], $d['interest_rate'], $d['start_date'], min(day_after($date), $d['maturity_date'])); $n++; if (bccomp($now, $d['accrued_interest'], 10) === 0) { continue; }
        $set[] = [$now, (int) $d['id']]; $more = bcsub(money_round($now, $dec), money_round($d['accrued_interest'], $dec), 4); if (bccomp($more, '0', 4) <= 0) { continue; }
        foreach ([['interest_expense', $more], ['interest_payable', '-' . $more]] as [$k, $v]) { $gl = deposit_gl($t, $d, $k, $date); $at = $d['branch_id'] . ':' . $gl . ':' . $k; $lines[$at] = [(int) $d['branch_id'], $gl, bcadd($lines[$at][2] ?? '0', $v, 4), null, $k === 'interest_payable' ? 'fixed_deposit_interest' : null, null]; }
        $events[] = [(int) $d['branch_id'], (int) $d['id'], $more];
    }
    if ($lines !== []) {
        ksort($lines); $j = post_journal($t, ['branch' => (int) q('SELECT id FROM branches WHERE tenant_id = ? ORDER BY is_head_office DESC, id LIMIT 1', [$t])->fetchColumn(), 'date' => $date, 'currency' => $day['currency'], 'source' => 'fixed_deposit_interest', 'reference' => 'FA-' . str_replace('-', '', $date), 'description' => 'Fixed deposit interest earned on ' . $date], array_values($lines));
        foreach (array_chunk($events, 200) as $part) { $v = []; foreach ($part as [$b, $id, $a]) { array_push($v, $t, $b, 'FA-' . str_replace('-', '', $date) . '-' . $id, $date, $day['currency'], $a, $j, $id, $a, $date); } q('INSERT INTO fixed_deposit_events (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, fixed_deposit_id, event_type, interest_amount, accrual_date) VALUES ' . implode(',', array_fill(0, count($part), "(?,?,?,?,?,?, 'posted', 'system', ?,?, 'interest_accrual', ?, ?)")), $v); }
    }
    foreach ($set as $s) { q('UPDATE fixed_deposits SET accrued_interest = ? WHERE tenant_id = ? AND id = ?', [$s[0], $t, $s[1]]); }
    return $n;
}
/** Marks deposits that have reached their maturity date, and tells the staff and the customers. */
function mature_deposits(int $t, string $next): int
{
    $rows = q("SELECT d.*, c.display_name FROM fixed_deposits d JOIN customers c ON c.tenant_id = d.tenant_id AND c.id = d.customer_id WHERE d.tenant_id = ? AND d.status = 'active' AND d.maturity_date <= ? ORDER BY d.id", [$t, $next])->fetchAll(); $at = [];
    foreach ($rows as $d) {
        q("UPDATE fixed_deposits SET status = 'matured' WHERE tenant_id = ? AND id = ?", [$t, $d['id']]); $at[(int) $d['branch_id']] = ($at[(int) $d['branch_id']] ?? 0) + 1; audit('fixed_deposit.matured', 'success', ['branch_id' => $d['branch_id'], 'target_type' => 'fixed_deposit', 'target_id' => $d['id'], 'after' => ['number' => $d['deposit_number'], 'instruction' => $d['maturity_instruction']]]);
        tell_customer($t, 'deposit.matured', (int) $d['customer_id'], ['amount' => money(bcadd($d['principal'], $d['expected_interest'], 4), $d['currency']), 'deposit' => $d['deposit_number'], 'interest' => money($d['expected_interest'], $d['currency'])], $d['deposit_number']);
    }
    foreach ($at as $b => $n) { notify_holders($t, ['fixed_deposits.create'], $b, $n === 1 ? 'A fixed deposit has matured' : "$n fixed deposits have matured", 'Pay them out or renew them, as each customer asked.', 'fixed_deposits.php?status=matured'); }
    return count($rows);
}
// KUDIX:BLOCK DEPOSITS END

// KUDIX:BLOCK EXPENSES START
// Expenses, bills to pay later, repeating expenses and other income.
//
//  * An expense is asked for by one person and approved by another. It enters the books only when someone who may post
//    expenses pays it, or records it as a bill to pay later.
//  * A bill to pay later is owed in the accounts payable account until its payment is posted.
//  * Tax withheld from a supplier is typed in by staff. KUDIX knows no tax rates.
//  * Nothing posted changes. A mistake is reversed, with a second approval.

const EXPENSE_WAYS = ['bank' => 'Bank account', 'cash' => 'Cash', 'mobile_money' => 'Mobile money', 'payable' => 'Record it now and pay later'];
const EXPENSE_EVERY = ['weekly' => 'Every week', 'monthly' => 'Every month', 'quarterly' => 'Every three months', 'annual' => 'Every year'];

function expense_filter(string $scope, string $x = 'x'): array { return $scope === 'own' ? ["$x.created_by = ?", [(int) $GLOBALS['kudixAccount']['id']]] : branch_filter($scope, "$x.branch_id"); }
/** Cash that an expense can be paid from: vaults and petty cash of the branch, and the signed-in person's own open till. */
function expense_cash(int $t, int $branch): array { $me = (int) $GLOBALS['kudixAccount']['id']; return q("SELECT c.id, c.name, c.balance, c.cash_type FROM cash_accounts c WHERE c.tenant_id = ? AND c.branch_id = ? AND c.is_active = 1 AND (c.cash_type IN ('vault','petty_cash') OR (c.cash_type = 'till' AND EXISTS (SELECT 1 FROM tellers l JOIN teller_sessions s ON s.tenant_id = l.tenant_id AND s.teller_id = l.id AND s.status = 'open' WHERE l.tenant_id = c.tenant_id AND l.cash_account_id = c.id AND l.user_id = ?))) ORDER BY c.cash_type, c.name", [$t, $branch, $me])->fetchAll(); }
function expense_banks(int $t): array { return array_column(q('SELECT id, CONCAT(bank_name, \' •••• \', RIGHT(account_number, 4)) AS name FROM bank_accounts WHERE tenant_id = ? AND is_active = 1 ORDER BY bank_name, account_number', [$t])->fetchAll(), 'name', 'id'); }
/** Locks and checks where money comes from or goes to. Returns way, cash account, till session, and the ledger line without its amount. */
function money_place(int $t, array $day, int $branch, string $way, int $cash, int $bank): array
{
    if ($way === 'cash') { need(in_array($cash, array_map('intval', array_column(expense_cash($t, $branch), 'id')), true), 'Choose a vault, petty cash or your own open till at this branch.'); $c = lock_cash($t, $cash); $s = null; if ($c['cash_type'] === 'till') { $s = till_session($t, $cash); need($s !== null && $s['business_date'] === $day['business_date'], 'Your till is not open for today.'); } return ['way' => $way, 'cash' => $c, 'session' => $s, 'bank' => null, 'line' => [(int) $c['branch_id'], (int) $c['gl_account_id'], 'cash_account', $cash]]; }
    if ($way === 'bank') { $b = one('SELECT * FROM bank_accounts WHERE tenant_id = ? AND id = ? AND is_active = 1', [$t, $bank]); need($b !== null, 'Choose a bank account.'); return ['way' => $way, 'cash' => null, 'session' => null, 'bank' => $bank, 'line' => [$branch, (int) $b['gl_account_id'], null, null]]; }
    need($way === 'mobile_money', 'Choose how the money moves.'); return ['way' => $way, 'cash' => null, 'session' => null, 'bank' => null, 'line' => [$branch, gl_account($t, 'provider.settlement', $day['business_date'], $branch), null, null]];
}
/** A ledger line for a place, with a signed amount. */
function place_line(array $place, string $amount): array { [$b, $gl, $kind, $id] = $place['line']; return [$b, $gl, $amount, null, $kind, $id]; }
/** The cash side of a posting, when it is paid in cash. */
function place_cash(int $t, array $place, string $way, string $amount, array $x): void { if ($place['cash'] !== null) { move_cash($t, $place['cash'], $place['session'], $way, $amount, $x); } }

/** Posts an approved expense: paid at once, or recorded as a bill. $r: way, cash, bank. */
function post_expense(int $t, array $day, int $id, array $r): string
{
    $e = one('SELECT e.*, c.name AS category, c.gl_account_id FROM expenses e JOIN expense_categories c ON c.tenant_id = e.tenant_id AND c.id = e.expense_category_id WHERE e.tenant_id = ? AND e.id = ? FOR UPDATE', [$t, $id]); need($e !== null && $e['status'] === 'approved', 'This expense is not approved, or has already been posted.'); $b = (int) $e['branch_id']; $date = $day['business_date']; $net = bcsub($e['amount'], $e['tax_amount'], 4); $me = (int) $GLOBALS['kudixAccount']['id'];
    $q = one("SELECT id FROM approval_requests WHERE tenant_id = ? AND action_code = 'expense.pay' AND subject_id = ? AND status = 'approved' FOR UPDATE", [$t, $id]); need($q !== null, 'This expense has no approval that is still open.');
    $lines = [[$b, (int) $e['gl_account_id'], $e['amount'], null, 'expense', $id, mb_substr($e['description'], 0, 255)]]; if (bccomp($e['tax_amount'], '0', 4) > 0) { $lines[] = [$b, gl_account($t, 'expense.tax', $date, $b), '-' . $e['tax_amount'], null, 'expense_tax', $id]; } $place = null;
    if ($r['way'] === 'payable') { $lines[] = [$b, gl_account($t, 'expense.payable', $date, $b), '-' . $net, null, 'expense_payable', $id]; } else { $place = money_place($t, $day, $b, $r['way'], $r['cash'], $r['bank']); $lines[] = place_line($place, '-' . $net); }
    request_done($t, (int) $q['id']); $j = post_journal($t, ['branch' => $b, 'date' => $date, 'currency' => $e['currency'], 'source' => 'expense', 'reference' => $e['reference'], 'description' => $e['category'] . ': ' . $e['description'], 'maker' => (int) $e['created_by'], 'approver' => (int) $e['approved_by']], $lines);
    if ($place !== null) { place_cash($t, $place, 'out', $net, ['journal' => $j, 'date' => $date, 'type' => 'expense', 'source' => 'expense', 'reference' => $e['reference'], 'notes' => $e['description'], 'maker' => (int) $e['created_by'], 'approver' => (int) $e['approved_by']]); }
    q("UPDATE expenses SET status = 'posted', txn_date = ?, journal_entry_id = ?, posted_by = ?, payment_method = ?, cash_account_id = ?, bank_account_id = ? WHERE tenant_id = ? AND id = ?", [$date, $j, $me, $r['way'], $place['cash']['id'] ?? null, $place['bank'] ?? null, $t, $id]);
    audit('expense.posted', 'success', ['branch_id' => $b, 'target_type' => 'expense', 'target_id' => $id, 'after' => ['reference' => $e['reference'], 'amount' => $e['amount'], 'tax_withheld' => $e['tax_amount'], 'way' => $r['way'], 'journal' => $j]]); return $e['reference'];
}
/** What is still owed on a bill recorded to pay later. */
function bill_owed(int $t, int $id): string { return (string) q("SELECT COALESCE(SUM(l.credit - l.debit),0) FROM journal_lines l JOIN journal_entries j ON j.tenant_id = l.tenant_id AND j.id = l.journal_entry_id AND j.status = 'posted' WHERE l.tenant_id = ? AND l.subledger_type = 'expense_payable' AND l.subledger_id = ?", [$t, $id])->fetchColumn(); }
/** The payment of a bill that is in force, or null. */
function bill_payment(int $t, int $id): ?array { return one("SELECT j.* FROM journal_entries j JOIN journal_lines l ON l.tenant_id = j.tenant_id AND l.journal_entry_id = j.id AND l.subledger_type = 'expense_payable' AND l.subledger_id = ? AND l.debit > 0 WHERE j.tenant_id = ? AND j.source_type = 'expense_payment' AND j.status = 'posted' AND j.reversal_of_id IS NULL AND NOT EXISTS (SELECT 1 FROM journal_entries v WHERE v.tenant_id = j.tenant_id AND v.reversal_of_id = j.id) ORDER BY j.id DESC LIMIT 1", [$id, $t]); }
/** Pays a bill that was recorded earlier. */
function pay_bill(int $t, array $day, int $id, array $r): string
{
    $e = one("SELECT * FROM expenses WHERE tenant_id = ? AND id = ? AND status = 'posted' AND payment_method = 'payable' AND reversal_of_id IS NULL FOR UPDATE", [$t, $id]); need($e !== null, 'This is not a bill waiting for payment.'); $owed = bill_owed($t, $id); need(bccomp($owed, '0', 4) > 0, 'This bill has already been paid.'); $b = (int) $e['branch_id']; $date = $day['business_date']; need($r['way'] !== 'payable', 'Choose how you pay.');
    $place = money_place($t, $day, $b, $r['way'], $r['cash'], $r['bank']); $ref = tenant_number($t, 'receipt_ep', 'EP-'); $gl = (int) q("SELECT gl_account_id FROM journal_lines WHERE tenant_id = ? AND journal_entry_id = ? AND subledger_type = 'expense_payable'", [$t, $e['journal_entry_id']])->fetchColumn(); $by = ['maker' => (int) $e['created_by'], 'approver' => (int) $e['approved_by']];
    $j = post_journal($t, ['branch' => $b, 'date' => $date, 'currency' => $e['currency'], 'source' => 'expense_payment', 'reference' => $ref, 'description' => 'Bill paid ' . $e['reference'] . ': ' . $e['description']] + $by, [[$b, $gl, $owed, null, 'expense_payable', $id], place_line($place, '-' . $owed)]); place_cash($t, $place, 'out', $owed, ['journal' => $j, 'date' => $date, 'type' => 'expense', 'source' => 'expense', 'reference' => $ref, 'notes' => $e['description']] + $by);
    audit('expense.bill_paid', 'success', ['branch_id' => $b, 'target_type' => 'expense', 'target_id' => $id, 'after' => ['reference' => $ref, 'amount' => $owed, 'way' => $r['way'], 'journal' => $j]]); return $ref;
}
/** Puts the cash of a reversed posting back where it came from, or takes it out again. */
function undo_cash(int $t, array $day, string $source, string $ref, int $journal, string $new, string $reason, int $maker, int $approver): void
{
    $row = one('SELECT * FROM cash_transactions WHERE tenant_id = ? AND source_type = ? AND source_reference = ?', [$t, $source, $ref]); if ($row === null) { return; } $c = lock_cash($t, (int) $row['cash_account_id']); $s = null;
    if ($c['cash_type'] === 'till') { $s = till_session($t, (int) $c['id']); need($s !== null && $s['business_date'] === $day['business_date'], $c['name'] . ' must be open, because the cash goes back through the same till.'); }
    move_cash($t, $c, $s, $row['direction'] === 'in' ? 'out' : 'in', $row['amount'], ['journal' => $journal, 'date' => $day['business_date'], 'type' => $row['txn_type'], 'source' => $source, 'reference' => $new, 'maker' => $maker, 'approver' => $approver, 'reversal_of' => (int) $row['id'], 'reason' => $reason]);
}
/** Reverses the payment of a bill ($payment), or a whole expense. */
function reverse_expense(int $t, array $day, int $id, ?string $payment, string $reason, int $maker, int $approver): string
{
    $e = one('SELECT * FROM expenses WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($e !== null && $e['status'] === 'posted' && $e['reversal_of_id'] === null, 'This expense cannot be reversed.'); $date = $day['business_date']; $paid = $e['payment_method'] === 'payable' ? bill_payment($t, $id) : null; $new = tenant_number($t, 'receipt_rv', 'RV-');
    if ($payment !== null) { need($paid !== null && $paid['source_reference'] === $payment, 'That payment has already been reversed.'); $j = reverse_journal($t, (int) $paid['id'], $date, $new, $reason, $maker, $approver); undo_cash($t, $day, 'expense', $payment, $j, $new, $reason, $maker, $approver); audit('expense.payment_reversed', 'success', ['branch_id' => $e['branch_id'], 'target_type' => 'expense', 'target_id' => $id, 'reason' => $reason, 'after' => ['payment' => $payment, 'reversal' => $new, 'journal' => $j]]); return $new; }
    need($paid === null, 'This bill has been paid. Reverse the payment first.'); $j = reverse_journal($t, (int) $e['journal_entry_id'], $date, $new, $reason, $maker, $approver); undo_cash($t, $day, 'expense', $e['reference'], $j, $new, $reason, $maker, $approver);
    q("INSERT INTO expenses (tenant_id, branch_id, reference, txn_date, currency, amount, status, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, expense_category_id, vendor_id, description, tax_amount, payment_method, cash_account_id, bank_account_id) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?, UTC_TIMESTAMP(), ?,?,?,?,?,?,?,?,?)", [$t, $e['branch_id'], $new, $date, $e['currency'], $e['amount'], $j, $id, $reason, $maker, $approver, $GLOBALS['kudixAccount']['id'], 'Reversal of ' . $e['reference'], $e['expense_category_id'], $e['vendor_id'], $e['description'], $e['tax_amount'], $e['payment_method'], $e['cash_account_id'], $e['bank_account_id']]);
    q("UPDATE expenses SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $id]); audit('expense.reversed', 'success', ['branch_id' => $e['branch_id'], 'target_type' => 'expense', 'target_id' => $id, 'reason' => $reason, 'after' => ['reversal' => $new, 'journal' => $j]]); return $new;
}
/** Books approved other income. */
function post_income(int $t, array $day, int $id, int $approver): string
{
    $i = one("SELECT * FROM other_income WHERE tenant_id = ? AND id = ? AND status = 'pending_approval' FOR UPDATE", [$t, $id]); need($i !== null, 'This income is no longer waiting.'); $b = (int) $i['branch_id']; $date = $day['business_date']; $maker = (int) $i['created_by']; $gl = one("SELECT id FROM gl_accounts WHERE tenant_id = ? AND id = ? AND is_active = 1 AND account_type = 'income'", [$t, $i['gl_account_id']]); need($gl !== null, 'The income account has been switched off.');
    if ($i['payment_method'] === 'cash') { $c = lock_cash($t, (int) $i['cash_account_id']); $place = ['way' => 'cash', 'cash' => $c, 'session' => null, 'bank' => null, 'line' => [(int) $c['branch_id'], (int) $c['gl_account_id'], 'cash_account', (int) $c['id']]]; need($c['cash_type'] !== 'till', 'Cash income goes into a vault or petty cash.'); } else { $place = money_place($t, $day, $b, $i['payment_method'], 0, (int) $i['bank_account_id']); }
    $j = post_journal($t, ['branch' => $b, 'date' => $date, 'currency' => $i['currency'], 'source' => 'other_income', 'reference' => $i['reference'], 'description' => $i['description'], 'maker' => $maker, 'approver' => $approver], [place_line($place, $i['amount']), [$b, (int) $i['gl_account_id'], '-' . $i['amount'], null, 'other_income', $id]]); place_cash($t, $place, 'in', $i['amount'], ['journal' => $j, 'date' => $date, 'type' => 'other_income', 'source' => 'other_income', 'reference' => $i['reference'], 'notes' => $i['description'], 'maker' => $maker, 'approver' => $approver]);
    q("UPDATE other_income SET status = 'posted', txn_date = ?, journal_entry_id = ?, approved_by = ?, approved_at = UTC_TIMESTAMP(), posted_by = ? WHERE tenant_id = ? AND id = ?", [$date, $j, $approver, $GLOBALS['kudixAccount']['id'], $t, $id]); audit('other_income.posted', 'success', ['branch_id' => $b, 'target_type' => 'other_income', 'target_id' => $id, 'after' => ['reference' => $i['reference'], 'amount' => $i['amount'], 'journal' => $j]]); return $i['reference'];
}
function reverse_income(int $t, array $day, int $id, string $reason, int $maker, int $approver): string
{
    $i = one('SELECT * FROM other_income WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($i !== null && $i['status'] === 'posted' && $i['reversal_of_id'] === null, 'This income cannot be reversed.'); $new = tenant_number($t, 'receipt_rv', 'RV-'); $j = reverse_journal($t, (int) $i['journal_entry_id'], $day['business_date'], $new, $reason, $maker, $approver); undo_cash($t, $day, 'other_income', $i['reference'], $j, $new, $reason, $maker, $approver);
    q("INSERT INTO other_income (tenant_id, branch_id, reference, txn_date, currency, amount, status, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, description, gl_account_id, payer_name, payment_method, cash_account_id, bank_account_id) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?, UTC_TIMESTAMP(), ?,?,?,?,?,?,?,?)", [$t, $i['branch_id'], $new, $day['business_date'], $i['currency'], $i['amount'], $j, $id, $reason, $maker, $approver, $GLOBALS['kudixAccount']['id'], 'Reversal of ' . $i['reference'], $i['description'], $i['gl_account_id'], $i['payer_name'], $i['payment_method'], $i['cash_account_id'], $i['bank_account_id']]);
    q("UPDATE other_income SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $id]); audit('other_income.reversed', 'success', ['branch_id' => $i['branch_id'], 'target_type' => 'other_income', 'target_id' => $id, 'reason' => $reason, 'after' => ['reversal' => $new, 'journal' => $j]]); return $new;
}
/** The next date of a repeating expense. The last day of a month stays the last day. */
function next_expense_date(string $every, string $date): string
{
    if ($every === 'weekly') { return (new DateTimeImmutable($date))->modify('+7 days')->format('Y-m-d'); } $d = new DateTimeImmutable($date); $m = $d->modify('first day of this month')->modify('+' . ['monthly' => 1, 'quarterly' => 3, 'annual' => 12][$every] . ' months'); $last = (int) $m->format('t');
    return $m->setDate((int) $m->format('Y'), (int) $m->format('n'), $d->format('j') === $d->format('t') ? $last : min((int) $d->format('j'), $last))->format('Y-m-d');
}
/** Writes a draft for every repeating expense that is due. Staff check it and send it for approval. */
function prepare_expenses(int $t, array $day, string $upto): int
{
    $n = 0; $at = [];
    foreach (q('SELECT * FROM recurring_expenses WHERE tenant_id = ? AND is_active = 1 AND next_due_on <= ? AND (ends_on IS NULL OR next_due_on <= ends_on) ORDER BY id FOR UPDATE', [$t, $upto])->fetchAll() as $r) {
        for ($due = $r['next_due_on'], $i = 0; $due <= $upto && ($r['ends_on'] === null || $due <= $r['ends_on']) && $i < 60; $i++) {
            q("INSERT INTO expenses (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, created_by, notes, expense_category_id, vendor_id, recurring_expense_id, description) VALUES (?,?,?,?,?,?, 'initiated', 'system', ?,?,?,?,?,?)", [$t, $r['branch_id'], tenant_number($t, 'expense', 'EX-'), $due, $r['currency'], $r['amount'], $r['created_by'], 'Due ' . $due, $r['expense_category_id'], $r['vendor_id'], $r['id'], $r['description']]); $n++; $at[(int) $r['branch_id']] = ($at[(int) $r['branch_id']] ?? 0) + 1; $due = next_expense_date($r['frequency'], $due);
        }
        q('UPDATE recurring_expenses SET next_due_on = ?, is_active = ? WHERE tenant_id = ? AND id = ?', [$due, $r['ends_on'] === null || $due <= $r['ends_on'] ? 1 : 0, $t, $r['id']]);
    }
    foreach ($at as $b => $c) { notify_holders($t, ['expenses.create'], $b, $c === 1 ? 'A repeating expense is due' : "$c repeating expenses are due", 'Check each one and send it for approval.', 'expenses.php?status=initiated'); } return $n;
}
// KUDIX:BLOCK EXPENSES END

// KUDIX:BLOCK AGENTS START
// Agency banking: agents' wallets, services, limits, commission, settlement and reversals.
//
//  * An agent works from a wallet. Taking a customer's cash lowers the wallet; paying a customer raises it.
//    The institution's own cash moves only when the agent settles with a branch or a bank.
//  * A wallet may go below zero only as far as the agent's credit limit. The part below zero is money the agent owes.
//  * A service is offered only while a commission rule exists for it, even when the commission is zero.
//  * Customers cannot yet prove their presence to KUDIX, so staff approve every withdrawal at an agent.
//  * Lock order: business day, till, agent wallet, susu account, savings accounts, loans, number series.

const AGENT_SERVICES = ['deposit' => 'Savings deposit', 'withdrawal' => 'Savings withdrawal', 'loan_repayment' => 'Loan repayment', 'susu_collection' => 'Susu contribution'];
const AGENT_ENTRIES = AGENT_SERVICES + ['wallet_funding' => 'Paid in by the agent', 'wallet_withdrawal' => 'Paid out to the agent', 'commission' => 'Commission'];

/** The agent record of the signed-in person, or null. */
function my_agent(int $t): ?array { return one('SELECT g.*, w.balance, w.credit_limit, b.name AS branch FROM agents g JOIN branches b ON b.tenant_id = g.tenant_id AND b.id = g.branch_id LEFT JOIN agent_wallets w ON w.tenant_id = g.tenant_id AND w.agent_id = g.id WHERE g.tenant_id = ? AND g.user_id = ?', [$t, $GLOBALS['kudixAccount']['id']]); }
/** Locks an agent's wallet and returns the agent with it. */
function lock_agent(int $t, int $id): array { $w = one('SELECT * FROM agent_wallets WHERE tenant_id = ? AND agent_id = ? FOR UPDATE', [$t, $id]); need($w !== null, 'That agent has not been approved yet.'); return one('SELECT * FROM agents WHERE tenant_id = ? AND id = ?', [$t, $id]) + ['wallet' => $w]; }
/** The commission rule in force: the agent's own rule first, then the general one. */
function agent_rule(int $t, int $agent, string $service, string $date): ?array { return one('SELECT * FROM agent_commission_rules WHERE tenant_id = ? AND service_type = ? AND (agent_id = ? OR agent_id IS NULL) AND is_active = 1 AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) ORDER BY agent_id IS NULL, effective_from DESC, id DESC LIMIT 1', [$t, $service, $agent, $date, $date]); }
function rule_commission(array $r, string $amount, int $dec): string
{
    if ($r['calculation'] === 'tiered') { $v = '0'; foreach (json_decode((string) $r['tiers'], true) as [$to, $c]) { $v = $c; if ($to !== null && bccomp($amount, (string) $to, 4) <= 0) { break; } } return bcadd((string) $v, '0', 4); }
    if ($r['calculation'] === 'fixed') { return bcadd($r['amount'], '0', 4); }
    $v = bcdiv(bcmul($amount, (string) $r['rate'], 12), '100', 12); if ($r['min_commission'] !== null && bccomp($v, $r['min_commission'], 12) < 0) { $v = $r['min_commission']; } if ($r['max_commission'] !== null && bccomp($v, $r['max_commission'], 12) > 0) { $v = $r['max_commission']; } return money_round($v, $dec);
}
function show_rule(array $r, string $cur): string
{
    if ($r['calculation'] === 'fixed') { return money($r['amount'], $cur) . ' each'; } if ($r['calculation'] === 'tiered') { $o = []; foreach (json_decode((string) $r['tiers'], true) as [$to, $c]) { $o[] = ($to === null ? 'above that' : 'up to ' . money($to)) . ': ' . money($c); } return implode(', ', $o); }
    return (float) $r['rate'] . '%' . ($r['min_commission'] !== null ? ', at least ' . money($r['min_commission']) : '') . ($r['max_commission'] !== null ? ', at most ' . money($r['max_commission']) : '');
}
/** Commission earned and not yet paid. */
function commission_owed(int $t, int $agent): string { return (string) q("SELECT (SELECT COALESCE(SUM(IF(reversal_of_id IS NULL, commission_amount, -commission_amount)),0) FROM agent_commissions WHERE tenant_id = ? AND agent_id = ?) - (SELECT COALESCE(SUM(IF(reversal_of_id IS NULL, amount, -amount)),0) FROM agent_transactions WHERE tenant_id = ? AND agent_id = ? AND txn_type = 'commission' AND status IN ('posted','reversed'))", [$t, $agent, $t, $agent])->fetchColumn(); }
/** What an agent has handled for customers on a date. */
function agent_used(int $t, int $agent, string $date): string { return (string) q("SELECT COALESCE(SUM(amount),0) FROM agent_transactions WHERE tenant_id = ? AND agent_id = ? AND txn_date = ? AND status = 'posted' AND reversal_of_id IS NULL AND txn_type IN ('deposit','withdrawal','loan_repayment','susu_collection')", [$t, $agent, $date])->fetchColumn(); }

/** Ledger lines for a change of balance: money held for the agent, and money the agent owes, are separate accounts. */
function wallet_lines(int $t, array $a, string $new, string $date): array
{
    $old = $a['wallet']['balance']; $up = static fn(string $v): string => bccomp($v, '0', 4) > 0 ? bcadd($v, '0', 4) : '0.0000'; $minus = static fn(string $v): string => bcmul($v, '-1', 4); $b = (int) $a['branch_id']; $id = (int) $a['id']; $r = [];
    $held = bcsub($up($new), $up($old), 4); $owes = bcsub($up($minus($new)), $up($minus($old)), 4); if (bccomp($held, '0', 4) !== 0) { $r[] = [$b, (int) $a['wallet']['gl_account_id'], $minus($held), null, 'agent_wallet', $id]; } if (bccomp($owes, '0', 4) !== 0) { $r[] = [$b, gl_account($t, 'agent.receivable', $date, $b), $owes, null, 'agent_receivable', $id]; } return $r;
}
/** Records one wallet entry and saves the new balance. $x: journal, date, type, reference, customer, savings, maker, approver, reversal_of, reason, notes. */
function move_wallet(int $t, array &$a, string $direction, string $amount, array $x): int
{
    $w = $a['wallet']; $new = $direction === 'credit' ? bcadd($w['balance'], $amount, 4) : bcsub($w['balance'], $amount, 4); need(bccomp(bcadd($new, $w['credit_limit'], 4), '0', 4) >= 0, 'The agent\'s wallet does not hold enough.'); $me = $GLOBALS['kudixAccount']['id'] ?? null;
    q("INSERT INTO agent_transactions (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, agent_id, agent_wallet_id, txn_type, direction, customer_id, savings_account_id, balance_after) VALUES (?,?,?,?,?,?, 'posted', 'agent', ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [$t, $a['branch_id'], $x['reference'], $x['date'], $w['currency'], $amount, $x['journal'], $x['reversal_of'] ?? null, $x['reason'] ?? null, $x['maker'] ?? $me, $x['approver'] ?? null, isset($x['approver']) ? gmdate('Y-m-d H:i:s') : null, $me, $x['notes'] ?? null, $a['id'], $w['id'], $x['type'], $direction, $x['customer'] ?? null, $x['savings'] ?? null, $new]); $id = (int) $GLOBALS['db']->lastInsertId();
    if (isset($x['reversal_of'])) { q("UPDATE agent_transactions SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $x['reversal_of']]); } q('UPDATE agent_wallets SET balance = ? WHERE tenant_id = ? AND id = ?', [$new, $t, $w['id']]); $a['wallet']['balance'] = $new; return $id;
}
/** Everything that must hold before an agent serves a customer. Returns the commission rule. */
function check_agent(int $t, array $day, array $a, string $service, string $amount): array
{
    $cur = $day['currency']; need(isset(AGENT_SERVICES[$service]), 'Choose a service.'); need($a['status'] === 'active', 'This agent is ' . $a['status'] . '.'); need_open_branch($t, (int) $a['branch_id']); $r = agent_rule($t, (int) $a['id'], $service, $day['business_date']); need($r !== null, 'Agents do not offer this service.'); need(bccomp($amount, '0', 4) > 0, 'Enter an amount greater than zero.');
    need($a['transaction_limit'] !== null && bccomp($amount, $a['transaction_limit'], 4) <= 0, 'The limit for one transaction is ' . money($a['transaction_limit'] ?? '0', $cur) . '.'); $used = agent_used($t, (int) $a['id'], $day['business_date']); need(bccomp(bcadd($used, $amount, 4), $a['daily_limit'] ?? '0', 4) <= 0, 'The daily limit is ' . money($a['daily_limit'] ?? '0', $cur) . '. ' . money($used, $cur) . ' has been used today.');
    if ($service !== 'withdrawal') { $free = bcadd($a['wallet']['balance'], $a['wallet']['credit_limit'], 4); need(bccomp($free, $amount, 4) >= 0, 'The wallet can cover only ' . money($free, $cur) . '. Pay cash into the wallet at the branch first.'); }
    return $r;
}
/** Finds what a customer's number refers to. Returns [record ID, customer ID, branch ID, name, detail for the agent] or null. */
function agent_target(int $t, string $service, string $number): ?array
{
    $number = preg_replace('/\D/', '', $number); if ($number === '') { return null; }
    if ($service === 'loan_repayment') { $l = one("SELECT l.*, c.display_name FROM loans l JOIN customers c ON c.tenant_id = l.tenant_id AND c.id = l.customer_id WHERE l.tenant_id = ? AND l.loan_number = ? AND l.status IN ('active','in_arrears')", [$t, $number]); return $l === null ? null : [(int) $l['id'], (int) $l['customer_id'], (int) $l['branch_id'], $l['display_name'], null]; }
    if ($service === 'susu_collection') { $s = one("SELECT a.*, c.display_name FROM susu_accounts a JOIN customers c ON c.tenant_id = a.tenant_id AND c.id = a.customer_id WHERE a.tenant_id = ? AND a.account_number = ? AND a.status = 'active'", [$t, $number]); return $s === null ? null : [(int) $s['id'], (int) $s['customer_id'], (int) $s['branch_id'], $s['display_name'], $s['contribution_amount']]; }
    $s = one("SELECT * FROM savings_accounts WHERE tenant_id = ? AND account_number = ? AND status IN ('active','dormant') AND savings_product_id NOT IN (SELECT z.id FROM savings_products z WHERE z.is_guarantee_fund = 1)", [$t, $number]); return $s === null ? null : [(int) $s['id'], (int) $s['customer_id'], (int) $s['branch_id'], $s['account_name'], $s['signing_rule']];
}
/**
 * Serves a customer at an agent. $r: service, id (account or loan), amount, times (susu), note. A withdrawal needs its approved request.
 * The customer's receipt, the wallet entry and the commission share one journal. Returns the receipt number.
 */
function serve_customer(int $t, array $day, int $agent, array $r, ?int $request = null): string
{
    $a = lock_agent($t, $agent); $me = (int) $GLOBALS['kudixAccount']['id']; $date = $day['business_date']; $dec = (int) $day['currency_decimals']; $service = $r['service']; $amount = $r['amount']; $b = (int) $a['branch_id']; $id = (int) $r['id']; $rule = check_agent($t, $day, $a, $service, $amount); need($service !== 'withdrawal' || $request !== null, 'A withdrawal needs approval first.');
    $fee = rule_commission($rule, $amount, $dec); $in = $service !== 'withdrawal'; $lines = wallet_lines($t, $a, $in ? bcsub($a['wallet']['balance'], $amount, 4) : bcadd($a['wallet']['balance'], $amount, 4), $date);
    if (bccomp($fee, '0', 4) > 0) { $lines[] = [$b, gl_account($t, 'agent.commission_expense', $date, $b), $fee, null, null, null]; $lines[] = [$b, gl_account($t, 'agent.commission_payable', $date, $b), bcmul($fee, '-1', 4), null, 'agent_commission', $agent]; }
    $safe = static function (int $customer, int $branch) use ($t, $me, $a, $b, $day): void { need(!is_own_customer($t, $me, $customer) && (int) $a['customer_id'] !== $customer, 'Agents cannot serve themselves.'); need($day['allow_interbranch'] || $branch === $b, 'Your institution allows transactions only at the customer\'s own branch.'); }; $note = 'At agent ' . $a['agent_code'] . ' ' . $a['business_name'] . (($r['note'] ?? '') !== '' ? '. ' . $r['note'] : ''); $approver = null; $maker = $me;
    if ($service === 'deposit') { $x = lock_accounts($t, [$id]); $s = $x[$id]; $safe((int) $s['customer_id'], (int) $s['branch_id']); check_paying_in($t, $s, $amount); $ref = post_receipt($t, $day, $x, [[$id, 'deposit', 'credit', $amount, null]], null, ['prefix' => 'DP', 'branch' => $b, 'channel' => 'agent', 'notes' => $note, 'lines' => $lines]); $customer = (int) $s['customer_id']; $table = 'savings_transactions'; }
    elseif ($service === 'withdrawal') {
        $x = lock_accounts($t, [$id]); $s = $x[$id]; $safe((int) $s['customer_id'], (int) $s['branch_id']); check_agent_withdrawal($t, $day, $s, $amount); $legs = [[$id, 'withdrawal', 'debit', $amount, null]]; foreach (fees_due($t, (int) $s['savings_product_id'], 'withdrawal', $date, $amount, $dec) as $f) { $legs[] = [$id, 'fee', 'debit', $f['amount'], $f]; }
        request_done($t, $request); $approver = approver_of($t, $request); $ref = post_receipt($t, $day, $x, $legs, null, ['prefix' => 'WD', 'branch' => $b, 'channel' => 'agent', 'notes' => $note, 'approver' => $approver, 'lines' => $lines]); $customer = (int) $s['customer_id']; $table = 'savings_transactions';
    } elseif ($service === 'loan_repayment') { $l = one('SELECT customer_id, branch_id FROM loans WHERE tenant_id = ? AND id = ?', [$t, $id]); $safe((int) $l['customer_id'], (int) $l['branch_id']); $ref = post_repayment($t, $day, ['loan' => $id, 'amount' => $amount, 'method' => 'agent', 'note' => $note, 'lines' => $lines], null, $b, $me, null); $customer = (int) $l['customer_id']; $table = 'loan_repayments'; }
    else { $s = one('SELECT * FROM susu_accounts WHERE tenant_id = ? AND id = ?', [$t, $id]); $safe((int) $s['customer_id'], (int) $s['branch_id']); need(bccomp(bcmul($s['contribution_amount'], (string) $r['times'], 4), $amount, 4) === 0, 'The contribution has changed. Look the customer up again.'); $ref = post_collection($t, $day, $id, (int) $r['times'], 'receipt', $note, ['branch' => $b, 'lines' => $lines]); $customer = (int) $s['customer_id']; $table = 'susu_collections'; }
    $j = (int) q("SELECT journal_entry_id FROM $table WHERE tenant_id = ? AND reference = ?", [$t, $ref])->fetchColumn(); $row = move_wallet($t, $a, $in ? 'debit' : 'credit', $amount, ['journal' => $j, 'date' => $date, 'type' => $service, 'reference' => $ref, 'customer' => $customer, 'savings' => $table === 'savings_transactions' ? $id : null, 'maker' => $maker, 'approver' => $approver, 'notes' => ($r['note'] ?? '') ?: null]);
    q('INSERT INTO agent_commissions (tenant_id, agent_id, agent_transaction_id, commission_rule_id, base_amount, commission_amount, earned_on, journal_entry_id) VALUES (?,?,?,?,?,?,?,?)', [$t, $agent, $row, $rule['id'], $amount, $fee, $date, $j]); audit('agent.' . $service, 'success', ['branch_id' => $b, 'target_type' => 'agent', 'target_id' => $agent, 'after' => ['receipt' => $ref, 'amount' => $amount, 'commission' => $fee]]); return $ref;
}
/** Rules for a withdrawal at an agent, checked when it is asked for and again when it is paid. */
function check_agent_withdrawal(int $t, array $day, array $s, string $amount): void
{
    need($s['signing_rule'] === 'single', 'Accounts with several signatories are paid only at a branch.'); check_paying_out($t, $s, $amount, $day['business_date']); $all = $amount; foreach (fees_due($t, (int) $s['savings_product_id'], 'withdrawal', $day['business_date'], $amount, (int) $day['currency_decimals']) as $f) { $all = bcadd($all, $f['amount'], 4); } need(bccomp(available($s), $all, 4) >= 0, 'The account does not have enough available.');
}
/** Takes the agent's part of a reversed customer receipt back: the wallet entry and its commission. Call after the receipt is reversed, with the wallet already locked. */
function undo_agent(int $t, array $day, ?array $a, string $ref, string $new, string $reason, int $maker, int $approver): void
{
    if ($a === null) { return; } $r = one('SELECT * FROM agent_transactions WHERE tenant_id = ? AND reference = ?', [$t, $ref]); $j = (int) q('SELECT id FROM journal_entries WHERE tenant_id = ? AND reversal_of_id = ?', [$t, $r['journal_entry_id']])->fetchColumn(); $date = $day['business_date']; $credit = $r['direction'] === 'debit'; $to = $credit ? bcadd($a['wallet']['balance'], $r['amount'], 4) : bcsub($a['wallet']['balance'], $r['amount'], 4);
    // The mirrored journal used the balances of that day. Correct the split between money held and money owed when it differs now.
    $gap = []; foreach (wallet_lines($t, $a, $to, $date) as $l) { $gap[$l[4]] = [$l[1], $l[2]]; } foreach (q("SELECT subledger_type, gl_account_id, SUM(debit - credit) AS n FROM journal_lines WHERE tenant_id = ? AND journal_entry_id = ? AND subledger_type IN ('agent_wallet','agent_receivable') GROUP BY subledger_type, gl_account_id", [$t, $j]) as $l) { $gap[$l['subledger_type']] = [(int) $l['gl_account_id'], bcsub($gap[$l['subledger_type']][1] ?? '0', $l['n'], 4)]; }
    $fix = []; foreach ($gap as $k => [$gl, $n]) { if (bccomp($n, '0', 4) !== 0) { $fix[] = [(int) $a['branch_id'], $gl, $n, null, $k, (int) $a['id']]; } } if ($fix !== []) { post_journal($t, ['branch' => (int) $a['branch_id'], 'date' => $date, 'currency' => $day['currency'], 'source' => 'agent', 'reference' => $new, 'description' => 'Agent balance ' . $a['agent_code']], $fix); }
    $id = move_wallet($t, $a, $credit ? 'credit' : 'debit', $r['amount'], ['journal' => $j, 'date' => $date, 'type' => $r['txn_type'], 'reference' => $new, 'customer' => $r['customer_id'], 'savings' => $r['savings_account_id'], 'maker' => $maker, 'approver' => $approver, 'reversal_of' => (int) $r['id'], 'reason' => $reason, 'notes' => "Reversal of $ref"]);
    $c = one('SELECT * FROM agent_commissions WHERE tenant_id = ? AND agent_transaction_id = ?', [$t, $r['id']]); if ($c !== null) { q('INSERT INTO agent_commissions (tenant_id, agent_id, agent_transaction_id, commission_rule_id, base_amount, commission_amount, earned_on, journal_entry_id, reversal_of_id) VALUES (?,?,?,?,?,?,?,?,?)', [$t, $a['id'], $id, $c['commission_rule_id'], $c['base_amount'], $c['commission_amount'], $date, $j, $c['id']]); }
}
/** The agent behind a customer receipt, locked, or null when a branch served the customer. */
function agent_behind(int $t, string $ref): ?array { $id = q("SELECT agent_id FROM agent_transactions WHERE tenant_id = ? AND reference = ? AND reversal_of_id IS NULL", [$t, $ref])->fetchColumn(); return $id === false ? null : lock_agent($t, (int) $id); }

/** Settles with an agent. $r: agent, type (agent_pays or branch_pays), amount, method (cash or bank), note. Returns the receipt number. */
function settle_agent(int $t, array $day, array $r, ?array $till, int $maker, ?int $request): string
{
    $a = lock_agent($t, (int) $r['agent']); $pays = $r['type'] === 'agent_pays'; $n = $r['amount']; $date = $day['business_date']; $b = (int) $a['branch_id']; $me = (int) $GLOBALS['kudixAccount']['id']; $cur = $day['currency']; need((int) $a['user_id'] !== $me && (int) $a['user_id'] !== $maker, 'Agents settle with a member of staff.'); need($a['wallet']['status'] === 'active', 'This wallet is closed.'); need(bccomp($n, '0', 4) > 0, 'Enter an amount greater than zero.');
    need($pays || bccomp($a['wallet']['balance'], $n, 4) >= 0, 'The wallet holds only ' . money($a['wallet']['balance'], $cur) . '.'); if ($request !== null) { request_done($t, $request); } $approver = $request === null ? null : approver_of($t, $request); $ref = tenant_number($t, 'receipt_as', 'AS-'); $signed = $pays ? $n : bcmul($n, '-1', 4); $lines = wallet_lines($t, $a, bcadd($a['wallet']['balance'], $signed, 4), $date); $branch = $b;
    if ($r['method'] === 'cash') { need($till !== null, 'Open your till first.'); $branch = (int) $till['cash']['branch_id']; need($day['allow_interbranch'] || $branch === $b, 'Agents settle at their own branch.'); $lines[] = [$branch, (int) $till['cash']['gl_account_id'], $signed, null, 'cash_account', (int) $till['cash']['id']]; } else { $lines[] = [$b, gl_account($t, 'bank.default', $date, $b), $signed, null, null, null]; }
    $j = post_journal($t, ['branch' => $branch, 'date' => $date, 'currency' => $cur, 'source' => 'agent', 'reference' => $ref, 'description' => ($pays ? 'Paid in by agent ' : 'Paid to agent ') . $a['agent_code'] . ' ' . $a['business_name']], $lines); if ($r['method'] === 'cash') { move_cash($t, $till['cash'], $till['session'], $pays ? 'in' : 'out', $n, ['journal' => $j, 'date' => $date, 'type' => 'agent_settlement', 'source' => 'agent', 'reference' => $ref, 'maker' => $maker, 'approver' => $approver]); }
    move_wallet($t, $a, $pays ? 'credit' : 'debit', $n, ['journal' => $j, 'date' => $date, 'type' => $pays ? 'wallet_funding' : 'wallet_withdrawal', 'reference' => $ref, 'maker' => $maker, 'approver' => $approver, 'notes' => ($r['method'] === 'bank' ? 'Bank. ' : '') . ($r['note'] ?? '') ?: null]);
    $last = q("SELECT MAX(period_to) FROM agent_settlements WHERE tenant_id = ? AND agent_id = ? AND status = 'posted'", [$t, $a['id']])->fetchColumn(); $from = min($last ? (new DateTimeImmutable($last))->modify('+1 day')->format('Y-m-d') : substr((string) $a['approved_at'], 0, 10), $date); $earned = (string) q('SELECT COALESCE(SUM(IF(reversal_of_id IS NULL, commission_amount, -commission_amount)),0) FROM agent_commissions WHERE tenant_id = ? AND agent_id = ? AND earned_on BETWEEN ? AND ?', [$t, $a['id'], $from, $date])->fetchColumn();
    q("INSERT INTO agent_settlements (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, created_by, approved_by, approved_at, posted_by, notes, agent_id, period_from, period_to, settlement_type, commission_total) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?,?)", [$t, $b, $ref, $date, $cur, $n, $r['method'] === 'bank' ? 'bank' : 'branch', $j, $maker, $approver, $approver === null ? null : gmdate('Y-m-d H:i:s'), $me, ($r['note'] ?? '') ?: null, $a['id'], $from, $date, $r['type'], $earned]);
    audit('agent.settled', 'success', ['branch_id' => $b, 'target_type' => 'agent', 'target_id' => $a['id'], 'after' => ['receipt' => $ref, 'type' => $r['type'], 'amount' => $n, 'method' => $r['method'], 'journal' => $j]]); return $ref;
}
/** Moves earned commission into the wallet. */
function pay_commission(int $t, array $day, int $agent, string $amount, int $maker, int $approver): string
{
    $a = lock_agent($t, $agent); $date = $day['business_date']; $b = (int) $a['branch_id']; need((int) $a['user_id'] !== (int) $GLOBALS['kudixAccount']['id'], 'You cannot pay your own commission.'); need(bccomp($amount, '0', 4) > 0 && bccomp($amount, commission_owed($t, $agent), 4) <= 0, 'The commission has changed. Ask again with the present amount.'); $ref = tenant_number($t, 'receipt_ac', 'AC-');
    $j = post_journal($t, ['branch' => $b, 'date' => $date, 'currency' => $day['currency'], 'source' => 'agent', 'reference' => $ref, 'description' => 'Commission paid to agent ' . $a['agent_code'] . ' ' . $a['business_name']], [[$b, gl_account($t, 'agent.commission_payable', $date, $b), $amount, null, 'agent_commission', $agent], ...wallet_lines($t, $a, bcadd($a['wallet']['balance'], $amount, 4), $date)]);
    move_wallet($t, $a, 'credit', $amount, ['journal' => $j, 'date' => $date, 'type' => 'commission', 'reference' => $ref, 'maker' => $maker, 'approver' => $approver]); audit('agent.commission_paid', 'success', ['branch_id' => $b, 'target_type' => 'agent', 'target_id' => $agent, 'after' => ['receipt' => $ref, 'amount' => $amount]]); return $ref;
}
/** Takes a settlement back. Cash returns through the same till. */
function reverse_settlement(int $t, array $day, string $ref, string $reason, int $maker, int $approver): string
{
    $c = one("SELECT * FROM cash_transactions WHERE tenant_id = ? AND source_type = 'agent' AND source_reference = ?", [$t, $ref]); $cash = $s = null; if ($c !== null) { $cash = lock_cash($t, (int) $c['cash_account_id']); $s = till_session($t, (int) $cash['id']); need($s !== null && $s['business_date'] === $day['business_date'], $cash['name'] . ' must be open, because the cash goes back through the same till.'); }
    $a = agent_behind($t, $ref); $r = one('SELECT * FROM agent_settlements WHERE tenant_id = ? AND reference = ?', [$t, $ref]); need($r !== null && $r['status'] === 'posted' && $r['reversal_of_id'] === null, 'This settlement has already been reversed.'); need((int) $a['user_id'] !== (int) $GLOBALS['kudixAccount']['id'], 'You cannot decide about your own wallet.'); $date = $day['business_date']; $new = tenant_number($t, 'receipt_rv', 'RV-'); $j = reverse_journal($t, (int) $r['journal_entry_id'], $date, $new, $reason);
    if ($c !== null) { move_cash($t, $cash, $s, $c['direction'] === 'in' ? 'out' : 'in', $c['amount'], ['journal' => $j, 'date' => $date, 'type' => $c['txn_type'], 'source' => 'agent', 'reference' => $new, 'maker' => $maker, 'approver' => $approver, 'reversal_of' => (int) $c['id'], 'reason' => $reason]); } undo_agent($t, $day, $a, $ref, $new, $reason, $maker, $approver);
    q("INSERT INTO agent_settlements (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, notes, agent_id, period_from, period_to, settlement_type, commission_total) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [$t, $r['branch_id'], $new, $date, $r['currency'], $r['amount'], $r['channel'], $j, $r['id'], $reason, $maker, $approver, gmdate('Y-m-d H:i:s'), $GLOBALS['kudixAccount']['id'], "Reversal of $ref", $r['agent_id'], $r['period_from'], $r['period_to'], $r['settlement_type'], $r['commission_total']]); q("UPDATE agent_settlements SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $r['id']]);
    audit('agent.settlement_reversed', 'success', ['branch_id' => $r['branch_id'], 'target_type' => 'agent', 'target_id' => $r['agent_id'], 'reason' => $reason, 'after' => ['receipt' => $ref, 'reversal' => $new, 'journal' => $j]]); return $new;
}
// KUDIX:BLOCK AGENTS END

// KUDIX:BLOCK APPROVALS START
// Maker-checker requests. One person asks, another decides. The database refuses a decision by the maker,
// except below the amount an institution has allowed in Settings; every such use is marked. Cash transfers never have that exception.
// Under Rules an institution can ask for up to three approvals, each by a role, from an amount on.

// Action => [name, permission the approver needs, carried out as soon as it is approved]
const ACCOUNTING_ACTIONS = ['journal.post', 'journal.reversal', 'provision.run', 'period.year_end']; // decided by accounting staff with the permission named below alone
const APPROVAL_ACTIONS = [
    'savings.deposit' => ['Deposit above limit', 'savings_transactions.approve', false], 'savings.withdrawal' => ['Withdrawal above limit', 'savings_transactions.approve', false],
    'savings.transfer' => ['Transfer', 'savings_transactions.approve', true], 'savings.charge' => ['Charge', 'savings_transactions.approve', true], 'savings.reversal' => ['Reversal', 'savings_transactions.approve', true],
    'savings.open' => ['New savings account', 'savings_accounts.approve', true], 'savings.close' => ['Close savings account', 'savings_accounts.approve', false],
    'cash.vault_in' => ['Opening cash of a vault', 'cash.approve', true], 'cash.bank_withdrawal' => ['Cash from the bank to a vault', 'cash.approve', true], 'cash.bank_deposit' => ['Cash from a vault to the bank', 'cash.approve', true], 'cash.vault_to_till' => ['Cash from a vault to a till', 'cash.approve', true], 'cash.till_to_vault' => ['Cash from a till to a vault', 'teller_sessions.approve', true], 'cash.till_to_till' => ['Cash from till to till', 'teller_sessions.approve', true], 'cash.vault_to_vault' => ['Cash from vault to vault', 'cash.approve', true], 'cash.branch_transfer' => ['Cash to another branch', 'cash.approve', true], 'cash.transfer_reversal' => ['Reversal of a cash transfer', 'cash.approve', true],
    'agent.open' => ['New agent', 'agents.approve', true], 'agent.withdrawal' => ['Withdrawal at an agent', 'savings_transactions.approve', false], 'agent.settlement' => ['Agent settlement', 'agent_settlements.approve', false], 'agent.commission' => ['Agent commission', 'agent_settlements.approve', true], 'agent.settlement_reversal' => ['Reversal of an agent settlement', 'agent_settlements.approve', true],
    'susu.payout' => ['Susu payout', 'susu_payouts.approve', false], 'susu.collection_reversal' => ['Reversal of a susu contribution', 'susu_collections.approve', true], 'susu.payout_reversal' => ['Reversal of a susu payout', 'susu_payouts.approve', true], 'susu.remittance_reversal' => ['Reversal of a cash handover', 'remittances.approve', true],
    'loan.repayment' => ['Loan repayment', 'loans.approve', false], 'loan.gf_repayment' => ['Loan paid from the guaranteed fund', 'savings_transactions.approve', true], 'loan.charge' => ['Loan charge', 'loans.approve', true], 'loan.restructure' => ['Change of loan schedule', 'loans.approve', true], 'loan.write_off' => ['Loan write-off', 'loans.approve', true],
    'loan.repayment_reversal' => ['Reversal of a loan repayment', 'loans.approve', true], 'loan.disbursement_reversal' => ['Reversal of a loan payout', 'loans.approve', true], 'loan.charge_reversal' => ['Reversal of a loan charge', 'loans.approve', true],
    'journal.post' => ['Accounting entry', 'journals.approve', true], 'journal.reversal' => ['Reversal of an accounting entry', 'journals.approve', true], 'provision.run' => ['Loan provisions', 'journals.approve', true], 'period.year_end' => ['Year-end closing', 'periods.close', true],
    'fixed_deposit.open' => ['New fixed deposit', 'fixed_deposits.approve', false], 'fixed_deposit.payout' => ['Fixed deposit payout', 'fixed_deposits.approve', false], 'fixed_deposit.renew' => ['Fixed deposit renewal', 'fixed_deposits.approve', true], 'fixed_deposit.break' => ['Early fixed deposit withdrawal', 'fixed_deposits.approve', false], 'fixed_deposit.reversal' => ['Reversal of a fixed deposit receipt', 'fixed_deposits.approve', true],
    'expense.pay' => ['Expense', 'expenses.approve', false], 'expense.reversal' => ['Reversal of an expense', 'expenses.approve', true], 'income.record' => ['Other income', 'other_income.approve', true], 'income.reversal' => ['Reversal of other income', 'other_income.approve', true],
    'payment.payout' => ['Payment to a customer', 'payments.approve', false], 'payment.reversal' => ['Payment sent back', 'payments.approve', true], 'payment.settlement' => ['Money between provider and bank', 'payments.approve', true],
    'savings.interest' => ['Interest correction', 'savings_transactions.approve', true], 'cash.collector_loss' => ['Collection cash lost', 'cash.approve', true],
];

/** True when the staff member and the customer share a phone number or email address, or the staff member's customer record is a member. */
function is_own_customer(int $t, int $userId, int $customerId): bool
{
    return one('SELECT u.id FROM users u JOIN customers c ON c.tenant_id = u.tenant_id AND (c.id = ? OR c.id IN (SELECT m.member_customer_id FROM customer_members m WHERE m.tenant_id = ? AND m.customer_id = ? AND m.left_on IS NULL)) WHERE u.tenant_id = ? AND u.id = ? AND ((u.phone IS NOT NULL AND u.phone IN (c.phone, c.alt_phone)) OR (u.email IS NOT NULL AND u.email = c.email)) LIMIT 1', [$customerId, $t, $customerId, $t, $userId]) !== null;
}
/** Actions that nobody may ever approve for themselves, whatever Settings allow. */
function never_own(string $action): bool { return str_starts_with($action, 'cash.') && $action !== 'cash.collector_loss'; }
/** How many approvals an action needs, and by which role each: a list of role IDs, null for any role with the right. */
function approval_levels(int $t, string $action, int $branch, ?string $amount): array
{
    $d = (string) q('SELECT business_date FROM tenant_settings WHERE tenant_id = ?', [$t])->fetchColumn(); $n = $amount ?? '0';
    $p = one('SELECT * FROM approval_policies WHERE tenant_id = ? AND action_code = ? AND is_active = 1 AND (branch_id IS NULL OR branch_id = ?) AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) AND min_amount <= ? AND (max_amount IS NULL OR max_amount >= ?) ORDER BY branch_id IS NULL, min_amount DESC, id DESC LIMIT 1', [$t, $action, $branch, $d, $d, $n, $n]);
    return $p === null ? [null] : array_map(static fn($x) => $x === null ? null : (int) $x, array_slice([$p['level1_role_id'], $p['level2_role_id'], $p['level3_role_id']], 0, (int) $p['required_levels']));
}
/** The role that must give the approval a request waits for now, or null for any role with the right. */
function level_role(array $r): ?int { $v = (json_decode((string) $r['payload'], true) ?: [])['levels'][(int) $r['current_level'] - 1] ?? null; return $v === null ? null : (int) $v; }
/** The permissions for the approval that is due now. A role named under Rules stands for the permission of the action itself. */
function level_needs(array $r): array { return level_role($r) === null ? approval_needs($r['action_code']) : ['approvals.approve']; }
function has_role(int $t, int $user, int $role): bool { return one('SELECT id FROM user_roles WHERE tenant_id = ? AND user_id = ? AND role_id = ? AND (valid_from IS NULL OR valid_from <= UTC_DATE()) AND (valid_to IS NULL OR valid_to >= UTC_DATE()) LIMIT 1', [$t, $user, $role]) !== null; }
/** The people who can give the approval a request waits for now. */
function level_people(int $t, array $r): array
{
    $ids = array_values(array_diff(holders($t, level_needs($r), (int) $r['branch_id']), [(int) $r['requested_by']])); $role = level_role($r); if ($role !== null) { $ids = array_values(array_filter($ids, static fn($u) => has_role($t, $u, $role))); }
    return (int) $r['current_level'] > 1 ? array_values(array_diff($ids, array_map('intval', q('SELECT decided_by FROM approval_decisions WHERE tenant_id = ? AND request_id = ?', [$t, $r['id']])->fetchAll(PDO::FETCH_COLUMN)))) : $ids;
}
/** The permissions a person needs, for every branch of the request, to decide it. */
function approval_needs(string $action): array { return in_array($action, ACCOUNTING_ACTIONS, true) ? [APPROVAL_ACTIONS[$action][1]] : ['approvals.approve', APPROVAL_ACTIONS[$action][1]]; }
/** Why the signed-in person cannot decide a request, or null when they can. */
function approval_block(int $t, array $r): ?string
{
    if (!isset(APPROVAL_ACTIONS[$r['action_code']])) { return 'This type of request is handled on its own page.'; } $me = $GLOBALS['kudixAccount'];
    $other = $r['subject_type'] === 'journal_entry' ? array_map('intval', q('SELECT DISTINCT branch_id FROM journal_lines WHERE tenant_id = ? AND journal_entry_id = ?', [$t, $r['subject_id']])->fetchAll(PDO::FETCH_COLUMN)) : [];
    $role = level_role($r); foreach (level_needs($r) as $perm) { $s = $me['permissions'][$perm] ?? null; if ($s === null || $s === 'own' || ($s === 'branch' && array_diff([(int) $r['branch_id'], ...$other], my_branches()) !== [])) { return 'Your role cannot decide this request.'; } }
    if ($role !== null && !has_role($t, (int) $me['id'], $role)) { return 'This approval is given by: ' . q('SELECT name FROM roles WHERE tenant_id = ? AND id = ?', [$t, $role])->fetchColumn() . '.'; }
    if ((int) $r['current_level'] > 1 && one('SELECT id FROM approval_decisions WHERE tenant_id = ? AND request_id = ? AND decided_by = ?', [$t, $r['id'], $me['id']]) !== null) { return 'You already approved this. The next approval is given by someone else.'; }
    if ((int) $r['requested_by'] === (int) $me['id'] && never_own($r['action_code'])) { return 'Someone else must decide your request.'; }
    if ((int) $r['requested_by'] === (int) $me['id']) { $set = one('SELECT allow_self_approval, self_approval_max FROM tenant_settings WHERE tenant_id = ?', [$t]); if (!$set['allow_self_approval'] || $r['amount'] === null || bccomp($r['amount'], (string) $set['self_approval_max'], 4) > 0) { return 'Someone else must decide your request.'; } }
    return null;
}
/** Names of the people who can decide a request, in words. Empty when nobody can. */
function approver_names(int $t, array $r, int $max = 3): string
{
    if (!isset(APPROVAL_ACTIONS[$r['action_code']])) { return ''; } $ids = level_people($t, $r); if ($ids === []) { return ''; }
    $names = q('SELECT full_name FROM users WHERE tenant_id = ? AND id IN (' . implode(',', array_fill(0, count($ids), '?')) . ') ORDER BY full_name', [$t, ...$ids])->fetchAll(PDO::FETCH_COLUMN); $more = count($names) - $max; $names = $more > 0 ? [...array_slice($names, 0, $max), $more . ($more === 1 ? ' other' : ' others')] : $names; $last = array_pop($names);
    return $names === [] ? $last : implode(', ', $names) . ' or ' . $last;
}
/** The next step of a waiting request: a button for someone who can decide it, otherwise the people it waits for. */
function approval_step(int $t, array $r): string
{
    if ($r['status'] !== 'pending') { return ''; } if (approval_block($t, $r) === null) { return '<a class="btn btn-sm btn-primary" href="approvals.php?id=' . (int) $r['id'] . '">Approve or reject</a>'; }
    $who = approver_names($t, $r); return '<small class="k-wait">' . ($who !== '' ? 'Waiting for ' . e($who) : 'Nobody can approve this yet. An administrator must give someone that right under Roles.') . '</small>';
}
/** Waiting requests that the signed-in person can decide, oldest first. No list of actions means every kind. */
function approvals_for_me(int $t, ?array $actions = null, int $max = 5): array
{
    $actions ??= array_keys(APPROVAL_ACTIONS); $actions = array_values(array_filter($actions, static fn($a) => array_filter(approval_needs($a), 'can') === approval_needs($a))); if ($actions === []) { return []; }
    $r = []; foreach (q("SELECT r.*, u.full_name FROM approval_requests r JOIN users u ON u.tenant_id = r.tenant_id AND u.id = r.requested_by WHERE r.tenant_id = ? AND r.status = 'pending' AND (r.expires_at IS NULL OR r.expires_at > UTC_TIMESTAMP()) AND r.action_code IN (" . implode(',', array_fill(0, count($actions), '?')) . ') ORDER BY r.id LIMIT 200', [$t, ...$actions]) as $x) { if (approval_block($t, $x) === null) { $r[] = $x; if (count($r) >= $max) { break; } } } return $r;
}
/** One loan application that waits for this person. */
function loan_to_decide(array $r, string $currency): string { return '<li class="is-violet"><i class="fa-solid fa-file-signature" aria-hidden="true"></i><span>' . ($r['group_loan_id'] !== null ? 'Group loan for ' : 'Loan for ') . e($r['display_name']) . '<small>' . e(($r['group_loan_id'] !== null ? $r['members'] . ((int) $r['members'] === 1 ? ' member, ' : ' members, ') : '') . $r['product'] . ', ' . $r['application_number'] . ', asked by ' . ($r['maker'] ?? '-') . ($r['submitted_at'] !== null ? ', ' . local_time($r['submitted_at']) : '')) . '</small></span><strong>' . e(money($r['requested_amount'], $currency)) . '</strong><a class="btn btn-sm btn-primary" href="' . ($r['group_loan_id'] !== null ? 'group_loan.php?id=' . (int) $r['group_loan_id'] : 'loan_application.php?id=' . (int) $r['id'] . '&amp;view=decisions') . '">Approve or reject</a></li>'; }
/** A panel with the requests this person can decide. Nothing is shown when there are none. */
function approvals_panel(int $t, ?array $actions = null): void
{
    $rows = approvals_for_me($t, $actions, 6); $loans = $actions === null ? loans_to_decide($t) : []; if ($rows === [] && $loans === []) { return; } $more = count($rows) > 5 || count($loans) > 5; $cur = (string) q('SELECT currency FROM tenant_settings WHERE tenant_id = ?', [$t])->fetchColumn();
    echo '<section class="k-panel k-panel-note" data-live="decide"><div class="k-panel-head"><h2>Waiting for your decision</h2><a href="approvals.php">All requests</a></div><ul class="k-rows">' . implode('', array_map(static fn($r) => loan_to_decide($r, $cur), array_slice($loans, 0, 5)));
    foreach (array_slice($rows, 0, 5) as $r) { echo '<li class="is-violet"><i class="fa-solid fa-circle-check" aria-hidden="true"></i><span>' . e($r['summary']) . '<small>' . e(APPROVAL_ACTIONS[$r['action_code']][0] . ', asked by ' . $r['full_name'] . ', ' . local_time($r['created_at'])) . '</small></span>' . ($r['amount'] !== null && bccomp($r['amount'], '0', 4) > 0 ? '<strong>' . e(money($r['amount'], $cur)) . '</strong>' : '') . '<a class="btn btn-sm btn-primary" href="approvals.php?id=' . (int) $r['id'] . '">Approve or reject</a></li>'; }
    echo '</ul>' . ($more ? '<p class="form-text mb-0">The oldest five of each kind are shown.</p>' : '') . '</section>';
}
/** Records a request. No amount means that a second person must always decide it; the database enforces this too. */
function request_approval(int $t, int $branch, string $action, string $subject, int $subjectId, ?string $amount, string $summary, array $payload): int
{
    need(one("SELECT id FROM approval_requests WHERE tenant_id = ? AND action_code = ? AND subject_type = ? AND subject_id = ? AND status = 'pending' AND requested_by = ? AND amount <=> ?", [$t, $action, $subject, $subjectId, $GLOBALS['kudixAccount']['id'], $amount]) === null, 'The same request is already waiting for approval.');
    $number = tenant_number($t, 'approval', 'AP-'); $levels = approval_levels($t, $action, $branch, $amount); if (count($levels) > 1 || $levels[0] !== null) { $payload['levels'] = $levels; }
    q('INSERT INTO approval_requests (tenant_id, branch_id, request_number, action_code, subject_type, subject_id, amount, summary, required_levels, payload, requested_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)', [$t, $branch, $number, $action, $subject, $subjectId, $amount, mb_substr($summary, 0, 255), count($levels), json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE), $GLOBALS['kudixAccount']['id']]);
    $id = (int) $GLOBALS['db']->lastInsertId();
    audit('approval.requested', 'success', ['branch_id' => $branch, 'target_type' => 'approval_request', 'target_id' => $id, 'after' => ['number' => $number, 'action' => $action, 'amount' => $amount, 'summary' => $summary]]);
    foreach (level_people($t, one('SELECT * FROM approval_requests WHERE tenant_id = ? AND id = ?', [$t, $id])) as $u) { notify_user($t, $u, 'Approval needed: ' . APPROVAL_ACTIONS[$action][0], mb_substr($summary, 0, 255), 'approvals.php?id=' . $id); }
    return $id;
}
/** Marks an approved request as carried out, so that it can never be used again. */
function request_done(int $t, int $id): void
{
    need(q("UPDATE approval_requests SET status = 'executed', executed_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND id = ? AND status = 'approved'", [$t, $id])->rowCount() === 1, 'This request has already been used or is not approved.');
}
/** Who approved a request, for the transaction record. */
function approver_of(int $t, int $request): ?int { $v = q("SELECT decided_by FROM approval_decisions WHERE tenant_id = ? AND request_id = ? AND decision = 'approved' ORDER BY level_no DESC LIMIT 1", [$t, $request])->fetchColumn(); return $v === false ? null : (int) $v; }
/** A second person must confirm. Returns true when the institution's own-approval allowance was used instead. */
function second_person(array $day, int $maker, string $amount, string $message): bool
{
    if ($maker !== (int) $GLOBALS['kudixAccount']['id']) { return false; }
    need($day['allow_self_approval'] && bccomp($amount, (string) $day['self_approval_max'], 4) <= 0, $message); return true;
}
// KUDIX:BLOCK APPROVALS END

// KUDIX:BLOCK TREASURY START
// Cash that moves between a bank account, a vault and a till.
//
//  * A transfer is asked for, approved by somebody else, sent, and received by somebody other than its sender. Each step is recorded with its person and time.
//  * The books change only when the cash was received. From the approval until then the amount is set aside, so that nothing else can use it.
//  * A movement at the bank is complete only with the number, date and picture of the bank slip.
//  * A finished transfer never changes. A wrong one is put right by a reversal, which is approved too.
//  * Lock order: business day, tills and vaults by ascending ID, bank account, the transfer itself.

const TRANSFER_TYPES = ['bank_withdrawal' => 'Bank to vault', 'bank_deposit' => 'Vault to bank', 'vault_to_till' => 'Vault to till', 'till_to_vault' => 'Till to vault', 'till_to_till' => 'Till to till', 'vault_to_vault' => 'Vault to vault', 'branch_transfer' => 'To another branch'];
const TRANSFER_STATES = ['pending_approval' => 'Waiting for approval', 'approved' => 'Approved, not sent yet', 'dispatched' => 'On the way', 'posted' => 'Completed', 'rejected' => 'Rejected', 'cancelled' => 'Cancelled', 'reversed' => 'Reversed'];
const CASE_ENDS = ['written_off' => 'The institution bears it', 'recovered' => 'The missing cash was brought back', 'found' => 'A wrong entry or count explains it', 'kept' => 'Nobody claims it: keep it as income', 'returned' => 'It goes back to its owner', 'entry' => 'An accounting entry already settled it'];

/** The state of a transfer in words and colour. */
function transfer_badge(string $s): string { return '<span class="k-status is-' . (['posted' => 'good', 'approved' => 'warn', 'dispatched' => 'warn', 'pending_approval' => 'warn'][$s] ?? 'bad') . '">' . e(TRANSFER_STATES[$s] ?? $s) . '</span>'; }
/** Whether a right of the signed-in person reaches a branch. */
function reaches(string $permission, int $branch): bool { $s = $GLOBALS['kudixAccount']['permissions'][$permission] ?? null; return $s === 'tenant' || ($s === 'branch' && in_array($branch, my_branches(), true)); }
/** Whether this person works with the vault page at all. An officer sees only their own till. */
function sees_vaults(): bool { return can('cash.view') && $GLOBALS['kudixAccount']['permissions']['cash.view'] !== 'own' && (can('cash.transfer') || can('cash.approve') || can('reports_cash.view')); }
/** What a bank account holds in the books. */
function bank_balance(int $t, int $gl): string { return bcadd((string) q("SELECT COALESCE(SUM(l.debit - l.credit), 0) FROM journal_lines l JOIN journal_entries j ON j.tenant_id = l.tenant_id AND j.id = l.journal_entry_id AND j.status = 'posted' WHERE l.tenant_id = ? AND l.gl_account_id = ?", [$t, $gl])->fetchColumn(), '0', 4); }

/** One end of a transfer, from 'cash:12' or 'bank:3'. $lock holds the row until the transaction ends. */
function cash_place(int $t, string $key, bool $lock = false): array
{
    [$k, $id] = explode(':', $key . ':'); $id = (int) $id; $for = $lock ? ' FOR UPDATE' : '';
    if ($k === 'bank') { $b = one("SELECT * FROM bank_accounts WHERE tenant_id = ? AND id = ?$for", [$t, $id]); need($b !== null && $b['is_active'], 'That bank account is not in use.'); return ['key' => "bank:$id", 'kind' => 'bank', 'id' => $id, 'branch' => $b['branch_id'] === null ? null : (int) $b['branch_id'], 'name' => $b['bank_name'] . ' ' . mask_account($b['account_number']), 'gl' => (int) $b['gl_account_id'], 'currency' => $b['currency'], 'holder' => null, 'row' => $b]; }
    $c = one("SELECT * FROM cash_accounts WHERE tenant_id = ? AND id = ? AND cash_type IN ('vault','till')$for", [$t, $id]); need($c !== null && $c['is_active'], 'That till or vault is not in use.');
    if ($c['cash_type'] === 'till') { need(one("SELECT id FROM tellers WHERE tenant_id = ? AND cash_account_id = ? AND status = 'active'", [$t, $id]) !== null, $c['name'] . ' is suspended.'); }
    return ['key' => "cash:$id", 'kind' => $c['cash_type'], 'id' => $id, 'branch' => (int) $c['branch_id'], 'name' => $c['name'], 'gl' => (int) $c['gl_account_id'], 'currency' => $c['currency'], 'holder' => $c['cash_type'] === 'till' ? (int) $c['custodian_user_id'] : null, 'row' => $c];
}
function transfer_kind(array $from, array $to): string
{
    need($from['key'] !== $to['key'], 'Choose two different places.'); need($from['kind'] !== 'bank' || $to['kind'] !== 'bank', 'Money between two bank accounts is not cash. Record it as an accounting entry.');
    $k = $from['kind'] . '_' . $to['kind']; need(!in_array($k, ['bank_till', 'till_bank'], true), 'Cash of the bank goes into a vault first, and from there to a till.');
    if ($k === 'bank_vault') { return 'bank_withdrawal'; } if ($k === 'vault_bank') { return 'bank_deposit'; }
    if ($from['branch'] !== $to['branch']) { need($k === 'vault_vault', 'Between branches, cash goes from vault to vault.'); return 'branch_transfer'; }
    return ['vault_till' => 'vault_to_till', 'till_vault' => 'till_to_vault', 'till_till' => 'till_to_till', 'vault_vault' => 'vault_to_vault'][$k];
}
/** The branch that sends. The bank belongs to the branch of the vault. */
function sending_branch(array $from, array $to): int { return (int) ($from['kind'] === 'bank' ? $to['branch'] : $from['branch']); }
/** What a place can still give: its balance less what is set aside for other transfers. */
function place_gives(int $t, array $p, int $but = 0): string
{
    if ($p['kind'] !== 'bank') { return bcsub($p['row']['balance'], cash_reserved($t, $p['id'], $but), 4); }
    return bcsub(bank_balance($t, $p['gl']), (string) q("SELECT COALESCE(SUM(amount), 0) FROM cash_transfers WHERE tenant_id = ? AND from_bank_account_id = ? AND status IN ('approved','dispatched') AND id <> ?", [$t, $p['id'], $but])->fetchColumn(), 4);
}
/** Everything that must be true of the two places, when a transfer is asked for, approved and sent. */
function check_places(int $t, array $day, array $from, array $to, string $amount, int $but = 0): void
{
    $cur = $day['currency']; need($from['currency'] === $cur && $to['currency'] === $cur, "Transfers are made in $cur only."); $kind = transfer_kind($from, $to);
    foreach (array_unique(array_filter([$from['branch'], $to['branch']])) as $b) { need_open_branch($t, $b); }
    if ($kind === 'branch_transfer') { need((bool) $day['allow_interbranch'], 'Cash may not move between branches. An administrator can allow it under Settings.'); }
    foreach ([$from, $to] as $p) { if ($p['kind'] === 'bank' && $p['branch'] !== null) { need($p['branch'] === sending_branch($from, $to), $p['name'] . ' belongs to another branch.'); } }
    foreach ([$from, $to] as $p) { if ($p['kind'] === 'till') { $s = till_session($t, $p['id']); need($s !== null, $p['name'] . ' is not open.'); need($s['business_date'] === $day['business_date'], $p['name'] . ' was opened on an earlier business day. It must be closed first.'); } }
    $can = place_gives($t, $from, $but); $aside = $from['kind'] === 'bank' ? '0' : cash_reserved($t, $from['id'], $but);
    need(bccomp($can, $amount, 4) >= 0, $from['kind'] === 'bank' ? 'The books show only ' . money($can, $cur) . ' at ' . $from['name'] . '.' : $from['name'] . ' can give only ' . money(bccomp($can, '0', 4) < 0 ? '0' : $can, $cur) . (bccomp($aside, '0', 4) > 0 ? '; ' . money($aside, $cur) . ' is set aside for other transfers' : '') . '.');
    if ($to['kind'] !== 'bank' && $to['row']['max_balance'] !== null) { $coming = (string) q("SELECT COALESCE(SUM(amount), 0) FROM cash_transfers WHERE tenant_id = ? AND to_cash_account_id = ? AND status IN ('approved','dispatched') AND id <> ?", [$t, $to['id'], $but])->fetchColumn(); need(bccomp(bcadd(bcadd($to['row']['balance'], $coming, 4), $amount, 4), $to['row']['max_balance'], 4) <= 0, $to['name'] . ' may hold only ' . money($to['row']['max_balance'], $cur) . '.'); }
}
/** Whether this person may ask for a transfer: whoever moves cash in the sending branch, and an officer for their own till. */
function may_ask_transfer(array $from, array $to): bool
{
    $me = (int) $GLOBALS['kudixAccount']['id']; if ($from['kind'] === 'till') { return $from['holder'] === $me && can('teller_sessions.open'); }
    return reaches('cash.transfer', sending_branch($from, $to)) || ($from['kind'] === 'vault' && $to['holder'] === $me && $from['branch'] === $to['branch'] && can('teller_sessions.open'));
}
/** Asks for a transfer. Nothing moves yet. Returns [ID, number]. */
function ask_transfer(int $t, array $day, string $fromKey, string $toKey, string $amount, string $purpose): array
{
    $me = $GLOBALS['kudixAccount']; need(bccomp($amount, '0', 4) > 0, 'Enter an amount greater than zero.'); need(mb_strlen($purpose) >= 3, 'Say what the cash is for.');
    $from = cash_place($t, $fromKey); $to = cash_place($t, $toKey); $kind = transfer_kind($from, $to); need(may_ask_transfer($from, $to), 'You cannot move cash from ' . $from['name'] . '.'); check_places($t, $day, $from, $to, $amount); $b = sending_branch($from, $to); $ref = tenant_number($t, 'cash_transfer', 'CT-');
    $s = $from['kind'] === 'till' ? till_session($t, $from['id']) : ($to['kind'] === 'till' ? till_session($t, $to['id']) : null); $at = static fn(array $p, string $k): ?int => ($p['kind'] === 'bank') === ($k === 'bank') ? $p['id'] : null;
    q("INSERT INTO cash_transfers (tenant_id, branch_id, reference, txn_date, currency, amount, status, created_by, from_cash_account_id, from_bank_account_id, to_cash_account_id, to_bank_account_id, teller_session_id, transfer_type, purpose) VALUES (?,?,?,?,?,?, 'pending_approval', ?,?,?,?,?,?,?,?)", [$t, $b, $ref, $day['business_date'], $day['currency'], $amount, $me['id'], $at($from, 'cash'), $at($from, 'bank'), $at($to, 'cash'), $at($to, 'bank'), $s['id'] ?? null, $kind, $purpose]); $id = (int) $GLOBALS['db']->lastInsertId();
    audit('cash_transfer.requested', 'success', ['branch_id' => $b, 'target_type' => 'cash_transfer', 'target_id' => $id, 'after' => ['reference' => $ref, 'type' => $kind, 'from' => $from['name'], 'to' => $to['name'], 'amount' => $amount, 'purpose' => $purpose]]);
    request_approval($t, $b, "cash.$kind", 'cash_transfer', $id, $amount, money($amount, $day['currency']) . ' from ' . $from['name'] . ' to ' . $to['name'] . ', for ' . $purpose, ['transfer' => $id]); return [$id, $ref];
}
/** A transfer with both its places, all locked in the right order: [transfer, from, to]. */
function lock_transfer(int $t, int $id, string $status): array
{
    $x = one('SELECT * FROM cash_transfers WHERE tenant_id = ? AND id = ?', [$t, $id]); need($x !== null, 'That transfer was not found.'); $keys = [];
    foreach (['from', 'to'] as $k) { $keys[$k] = $x[$k . '_cash_account_id'] !== null ? 'cash:' . $x[$k . '_cash_account_id'] : 'bank:' . $x[$k . '_bank_account_id']; }
    $list = $keys; usort($list, static fn($a, $b) => [$a[0] === 'b', (int) substr($a, 5)] <=> [$b[0] === 'b', (int) substr($b, 5)]); $p = []; foreach ($list as $k) { $p[$k] = cash_place($t, $k, true); }
    $x = one('SELECT * FROM cash_transfers WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($x['status'] === $status, 'This transfer is now: ' . lcfirst(TRANSFER_STATES[$x['status']] ?? $x['status']) . '.'); return [$x, $p[$keys['from']], $p[$keys['to']]];
}
function may_send(array $x, array $from, array $to): bool { return $from['kind'] === 'till' ? $from['holder'] === (int) $GLOBALS['kudixAccount']['id'] : reaches('cash.transfer', sending_branch($from, $to)); }
/** Whoever takes the cash in: the officer for their till; for a vault or a bank slip, whoever moves or approves cash there. Never its sender. */
function may_receive(array $x, array $from, array $to): bool
{
    $me = (int) $GLOBALS['kudixAccount']['id']; if (in_array($me, [(int) $x['dispatched_by'], (int) $x['slip_by']], true)) { return false; } if ($to['kind'] === 'till') { return $to['holder'] === $me; }
    $b = $to['kind'] === 'bank' ? sending_branch($from, $to) : (int) $to['branch']; return reaches('cash.transfer', $b) || reaches('cash.approve', $b);
}
/** The last approval was given: the cash is set aside and can be sent. */
function approve_transfer(int $t, array $day, int $id): string
{
    [$x, $from, $to] = lock_transfer($t, $id, 'pending_approval'); $me = $GLOBALS['kudixAccount']; need((int) $x['created_by'] !== (int) $me['id'], 'Someone else must approve a transfer you asked for.'); check_places($t, $day, $from, $to, $x['amount'], $id);
    q("UPDATE cash_transfers SET status = 'approved', approved_by = ?, approved_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND id = ?", [$me['id'], $t, $id]); audit('cash_transfer.approved', 'success', ['branch_id' => $x['branch_id'], 'target_type' => 'cash_transfer', 'target_id' => $id, 'after' => ['reference' => $x['reference'], 'amount' => $x['amount']]]);
    $say = money($x['amount'], $x['currency']) . ' from ' . $from['name'] . ' to ' . $to['name'] . ' was approved. Send the cash and record it.'; if ($from['kind'] === 'till') { notify_user($t, (int) $from['holder'], 'Cash can be sent', $say, "cash_transfer.php?id=$id"); } else { notify_holders($t, ['cash.transfer'], (int) $x['branch_id'], 'Cash can be sent', $say, "cash_transfer.php?id=$id", (int) $me['id']); }
    return 'Approved. ' . money($x['amount'], $x['currency']) . ' is set aside. It moves in the books when it was sent and received.';
}
/** The bank slip as it was typed: [number, date]. */
function slip_words(array $day, string $number, string $date): array
{
    need(preg_match('/^[\p{L}\p{N} .\/_-]{3,80}$/u', $number) === 1, 'Enter the number on the bank slip.'); $d = parse_date($date); need($d !== null, 'Enter the date on the bank slip.'); need($d <= max($day['business_date'], $day['calendar_date']), 'The date on the bank slip is still ahead.'); need($d >= (new DateTimeImmutable($day['business_date']))->modify('-60 days')->format('Y-m-d'), 'The date on the bank slip is more than 60 days ago.'); return [$number, $d];
}
/** Keeps the number of a bank slip from being used for a second movement of the same bank account. */
function slip_unused(int $t, array $x, string $number): void
{
    $bank = $x['from_bank_account_id'] ?? $x['to_bank_account_id']; need(one("SELECT id FROM cash_transfers WHERE tenant_id = ? AND ? IN (from_bank_account_id, to_bank_account_id) AND bank_reference = ? AND id <> ? AND reversal_of_id IS NULL AND status IN ('dispatched','posted') LIMIT 1", [$t, $bank, $number, $x['id']]) === null, 'That bank slip was already used for another transfer.');
}
/** The cash left. $slip is [number, date, stored file] for cash drawn at the bank. */
function send_transfer(int $t, array $day, int $id, string $carrier, ?array $slip = null): string
{
    [$x, $from, $to] = lock_transfer($t, $id, 'approved'); $me = $GLOBALS['kudixAccount']; need(may_send($x, $from, $to), 'You cannot send cash from ' . $from['name'] . '.'); check_places($t, $day, $from, $to, $x['amount'], $id); need($x['transfer_type'] !== 'branch_transfer' || $carrier !== '', 'Say who carries the cash.'); $s = [null, null, null, null, null];
    if ($from['kind'] === 'bank') { need($slip !== null && $slip[2] !== null, 'Add a picture or PDF of the bank slip.'); slip_unused($t, $x, $slip[0]); $s = [$slip[0], $slip[1], $slip[2]['storage_path'], $slip[2]['original_name'], $slip[2]['sha256']]; }
    q("UPDATE cash_transfers SET status = 'dispatched', dispatched_by = ?, dispatched_at = UTC_TIMESTAMP(), carrier = ?, bank_reference = ?, bank_date = ?, slip_path = ?, slip_name = ?, slip_sha256 = ?, slip_by = ? WHERE tenant_id = ? AND id = ?", [$me['id'], $carrier ?: null, ...$s, $s[0] === null ? null : $me['id'], $t, $id]);
    audit('cash_transfer.sent', 'success', ['branch_id' => $x['branch_id'], 'target_type' => 'cash_transfer', 'target_id' => $id, 'after' => ['reference' => $x['reference'], 'amount' => $x['amount'], 'carrier' => $carrier ?: null, 'bank_slip' => $s[0]]]);
    $say = money($x['amount'], $x['currency']) . ' from ' . $from['name'] . ' is on the way to ' . $to['name'] . '. Count it and record that you received it.'; if ($to['kind'] === 'till') { notify_user($t, (int) $to['holder'], 'Cash is on its way to your till', $say, "cash_transfer.php?id=$id"); } elseif ($to['kind'] === 'vault') { foreach (array_unique([...holders($t, ['cash.transfer'], $to['branch']), ...holders($t, ['cash.approve'], $to['branch'])]) as $u) { if ($u !== (int) $me['id']) { notify_user($t, $u, 'Cash is on its way', $say, "cash_transfer.php?id=$id"); } } }
    return $to['kind'] === 'bank' ? 'Recorded. After paying the cash in, add the bank slip here.' : 'Recorded as sent. The books change when ' . $to['name'] . ' confirms it.';
}
/** The slip of cash that was paid in at the bank. Somebody else then confirms it. */
function add_slip(int $t, array $day, int $id, array $slip): string
{
    [$x, $from, $to] = lock_transfer($t, $id, 'dispatched'); need($to['kind'] === 'bank' && may_send($x, $from, $to), 'You cannot add a bank slip here.'); need($slip[2] !== null, 'Add a picture or PDF of the bank slip.'); slip_unused($t, $x, $slip[0]); $me = $GLOBALS['kudixAccount'];
    q('UPDATE cash_transfers SET bank_reference = ?, bank_date = ?, slip_path = ?, slip_name = ?, slip_sha256 = ?, slip_by = ? WHERE tenant_id = ? AND id = ?', [$slip[0], $slip[1], $slip[2]['storage_path'], $slip[2]['original_name'], $slip[2]['sha256'], $me['id'], $t, $id]);
    audit('cash_transfer.slip_added', 'success', ['branch_id' => $x['branch_id'], 'target_type' => 'cash_transfer', 'target_id' => $id, 'before' => ['bank_slip' => $x['bank_reference']], 'after' => ['bank_slip' => $slip[0], 'date' => $slip[1], 'file' => $slip[2]['sha256']]]);
    foreach (array_unique([...holders($t, ['cash.transfer'], (int) $x['branch_id']), ...holders($t, ['cash.approve'], (int) $x['branch_id'])]) as $u) { if ($u !== (int) $me['id']) { notify_user($t, $u, 'A bank deposit waits to be confirmed', money($x['amount'], $x['currency']) . ' to ' . $to['name'] . ', slip ' . $slip[0] . '. Compare it with the slip and confirm.', "cash_transfer.php?id=$id"); } } return 'Bank slip added. Somebody else now confirms it.';
}
/** The cash arrived and was counted. Now it moves in the books. */
function receive_transfer(int $t, array $day, int $id, string $counted): string
{
    [$x, $from, $to] = lock_transfer($t, $id, 'dispatched'); $me = $GLOBALS['kudixAccount']; $cur = $x['currency']; $n = $x['amount']; need(!in_array((int) $me['id'], [(int) $x['dispatched_by'], (int) $x['slip_by']], true), $to['kind'] === 'bank' ? 'Someone else must confirm the bank slip.' : 'Someone else must receive the cash you sent.'); need(may_receive($x, $from, $to), 'You cannot receive cash for ' . $to['name'] . '.'); $bank = $from['kind'] === 'bank' || $to['kind'] === 'bank';
    if ($bank) { need($x['bank_reference'] !== null && $x['slip_path'] !== null, 'The bank slip is still missing.'); } $c = parse_money($counted, (int) $day['currency_decimals']); need($c !== null, 'Enter the amount you counted.');
    need(bccomp($c, $n, 4) === 0, 'You ' . ($to['kind'] === 'bank' ? 'read' : 'counted') . ' ' . money($c, $cur) . ', but ' . money($n, $cur) . ' was sent. Check again. If it still differs, do not receive it: the sender takes it back, and the difference is found there.');
    $fs = $from['kind'] === 'till' ? till_session($t, $from['id']) : null; $ts = $to['kind'] === 'till' ? till_session($t, $to['id']) : null; foreach ([[$from, $fs], [$to, $ts]] as [$p, $s]) { if ($p['kind'] === 'till') { need($s !== null && $s['business_date'] === $day['business_date'], $p['name'] . ' is not open today.'); } } $b = (int) $x['branch_id'];
    $line = static fn(array $p, string $v): array => [$p['branch'] !== null && $p['kind'] !== 'bank' ? $p['branch'] : $b, $p['gl'], $v, null, $p['kind'] === 'bank' ? 'bank_account' : 'cash_account', $p['id']];
    $j = post_journal($t, ['branch' => $b, 'date' => $day['business_date'], 'currency' => $cur, 'source' => 'cash', 'reference' => $x['reference'], 'description' => $from['name'] . ' to ' . $to['name'] . ($bank ? ', slip ' . $x['bank_reference'] : ''), 'maker' => (int) $x['created_by'], 'approver' => (int) $x['approved_by']], [$line($to, $n), $line($from, '-' . $n)]);
    $o = ['journal' => $j, 'date' => $day['business_date'], 'type' => $bank ? $x['transfer_type'] : 'transfer', 'source' => 'cash_transfer', 'reference' => $x['reference'], 'maker' => (int) $x['created_by'], 'approver' => (int) $x['approved_by'], 'notes' => $x['purpose'], 'transfer' => $id];
    if ($from['kind'] !== 'bank') { move_cash($t, $from['row'], $fs, 'out', $n, $o); } if ($to['kind'] !== 'bank') { move_cash($t, $to['row'], $ts, 'in', $n, $o); }
    q("UPDATE cash_transfers SET status = 'posted', txn_date = ?, journal_entry_id = ?, posted_by = ?, received_by = ?, received_at = UTC_TIMESTAMP(), teller_session_id = COALESCE(?, teller_session_id) WHERE tenant_id = ? AND id = ?", [$day['business_date'], $j, $me['id'], $me['id'], $ts['id'] ?? $fs['id'] ?? null, $t, $id]);
    audit('cash_transfer.received', 'success', ['branch_id' => $to['branch'] ?? $b, 'target_type' => 'cash_transfer', 'target_id' => $id, 'after' => ['reference' => $x['reference'], 'amount' => $n, 'from' => $from['name'], 'to' => $to['name'], 'journal' => $j]]);
    foreach (array_unique([(int) $x['created_by'], (int) $x['dispatched_by']]) as $u) { if ($u !== (int) $me['id']) { notify_user($t, $u, 'Cash was received', $me['full_name'] . ' received ' . money($n, $cur) . ' for ' . $to['name'] . '.', "cash_transfer.php?id=$id"); } } return money($n, $cur) . ($to['kind'] === 'bank' ? ' is confirmed at ' : ' is now in ') . $to['name'] . '.';
}
/** Whether this person may stop a transfer in the state it is in. */
function may_stop(array $x, ?array $from, ?array $to): bool
{
    $me = (int) $GLOBALS['kudixAccount']['id']; $b = (int) $x['branch_id']; $own = (int) $x['created_by'] === $me;
    return match ($x['status']) { 'pending_approval' => $own, 'approved' => $own || reaches('cash.approve', $b) || ($from !== null && $to !== null && may_send($x, $from, $to)), 'dispatched' => (int) $x['dispatched_by'] === $me || reaches('cash.approve', $b) || ($from !== null && $to !== null && may_receive($x, $from, $to)), default => false };
}
/** Stops a transfer before it is finished. The books never changed, so the cash is still with its sender. */
function stop_transfer(int $t, int $id, string $why): string
{
    $r = one("SELECT id FROM approval_requests WHERE tenant_id = ? AND subject_type = 'cash_transfer' AND subject_id = ? AND action_code <> 'cash.transfer_reversal' AND status = 'pending' FOR UPDATE", [$t, $id]); $x = one('SELECT * FROM cash_transfers WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($x !== null, 'That transfer was not found.'); need(in_array($x['status'], ['pending_approval', 'approved', 'dispatched'], true), 'This transfer is now: ' . lcfirst(TRANSFER_STATES[$x['status']] ?? $x['status']) . '.');
    $from = $to = null; try { $from = cash_place($t, $x['from_cash_account_id'] !== null ? 'cash:' . $x['from_cash_account_id'] : 'bank:' . $x['from_bank_account_id']); $to = cash_place($t, $x['to_cash_account_id'] !== null ? 'cash:' . $x['to_cash_account_id'] : 'bank:' . $x['to_bank_account_id']); } catch (DomainException) { } // a place that was switched off must not keep cash waiting for ever
    need(may_stop($x, $from, $to), 'You cannot cancel this transfer.'); need(mb_strlen($why) >= 3, 'Say why.'); $me = $GLOBALS['kudixAccount']; if ($r !== null) { q("UPDATE approval_requests SET status = 'cancelled' WHERE tenant_id = ? AND id = ?", [$t, $r['id']]); }
    q("UPDATE cash_transfers SET status = 'cancelled', closed_by = ?, closed_at = UTC_TIMESTAMP(), closed_reason = ? WHERE tenant_id = ? AND id = ?", [$me['id'], $why, $t, $id]); audit('cash_transfer.cancelled', 'success', ['branch_id' => $x['branch_id'], 'target_type' => 'cash_transfer', 'target_id' => $id, 'reason' => $why, 'before' => ['status' => $x['status']], 'after' => ['reference' => $x['reference'], 'amount' => $x['amount']]]);
    foreach (array_unique(array_filter([(int) $x['created_by'], (int) $x['dispatched_by']])) as $u) { if ($u !== (int) $me['id']) { notify_user($t, $u, 'A cash transfer was cancelled', $x['reference'] . ' of ' . money($x['amount'], $x['currency']) . ', by ' . $me['full_name'] . ': ' . $why, "cash_transfer.php?id=$id"); } }
    return $x['status'] === 'dispatched' ? 'Cancelled. The cash goes back to its sender; the books never changed.' : 'Cancelled.';
}
/** The approver said no. */
function reject_transfer(int $t, int $id, string $why): void
{
    $me = $GLOBALS['kudixAccount']; $x = one('SELECT branch_id, reference FROM cash_transfers WHERE tenant_id = ? AND id = ?', [$t, $id]);
    need(q("UPDATE cash_transfers SET status = 'rejected', closed_by = ?, closed_at = UTC_TIMESTAMP(), closed_reason = ? WHERE tenant_id = ? AND id = ? AND status = 'pending_approval'", [$me['id'], $why, $t, $id])->rowCount() === 1, 'This transfer is no longer waiting for approval.'); audit('cash_transfer.rejected', 'success', ['branch_id' => $x['branch_id'], 'target_type' => 'cash_transfer', 'target_id' => $id, 'reason' => $why, 'after' => ['reference' => $x['reference']]]);
}
/** Why a finished transfer cannot be reversed, or null. */
function unreversible(int $t, array $x): ?string
{
    if ($x['reversal_of_id'] !== null) { return 'This is itself a reversal.'; } if ($x['status'] !== 'posted') { return 'Only a completed transfer can be reversed.'; }
    if (one("SELECT id FROM approval_requests WHERE tenant_id = ? AND subject_type = 'cash_transfer' AND subject_id = ? AND action_code = 'cash.transfer_reversal' AND status = 'pending'", [$t, $x['id']]) !== null) { return 'A reversal already waits for approval.'; }
    if (($x['from_bank_account_id'] ?? $x['to_bank_account_id']) !== null && one("SELECT i.id FROM reconciliation_items i JOIN journal_lines l ON l.tenant_id = i.tenant_id AND l.id = i.journal_line_id WHERE i.tenant_id = ? AND l.journal_entry_id = ? LIMIT 1", [$t, $x['journal_entry_id']]) !== null) { return 'It is already matched with a bank statement. Correct it with an accounting entry.'; } return null;
}
function ask_reversal(int $t, array $day, int $id, string $why): void
{
    $x = one('SELECT * FROM cash_transfers WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($x !== null && reaches('cash.transfer', (int) $x['branch_id']), 'You cannot reverse this transfer.'); $no = unreversible($t, $x); need($no === null, (string) $no); need(mb_strlen($why) >= 5, 'Say what was wrong.');
    request_approval($t, (int) $x['branch_id'], 'cash.transfer_reversal', 'cash_transfer', $id, $x['amount'], 'Reverse ' . $x['reference'] . ' of ' . money($x['amount'], $day['currency']) . ': ' . $why, ['transfer' => $id, 'reason' => $why]);
}
/** Puts a finished transfer back with a linked record. The cash must still be where it went. */
function reverse_transfer(int $t, array $day, int $id, string $why, int $maker): string
{
    [$x, $from, $to] = lock_transfer($t, $id, 'posted'); $me = $GLOBALS['kudixAccount']; $no = unreversible($t, $x); need($no === null || str_contains($no, 'already waits'), (string) $no); $ref = tenant_number($t, 'cash_transfer', 'CT-'); $n = $x['amount'];
    $legs = static fn(array $p): bool => $p['kind'] === 'bank' || one("SELECT id FROM cash_transactions WHERE tenant_id = ? AND cash_account_id = ? AND source_type = 'cash_transfer' AND source_reference = ? AND status = 'posted' AND reversal_of_id IS NULL", [$t, $p['id'], $x['reference']]) !== null; need($legs($from) && $legs($to), 'The entries of this transfer were not found.');
    $ses = static function (array $p) use ($t, $day): ?array { if ($p['kind'] !== 'till') { return null; } $s = till_session($t, $p['id']); need($s !== null && $s['business_date'] === $day['business_date'], $p['name'] . ' is not open today. Ask for a new transfer the other way instead.'); return $s; }; $fs = $ses($from); $ts = $ses($to);
    $j = reverse_journal($t, (int) $x['journal_entry_id'], $day['business_date'], $ref, $why, $maker, (int) $me['id']); $leg = static fn(array $p): int => (int) q("SELECT id FROM cash_transactions WHERE tenant_id = ? AND cash_account_id = ? AND source_type = 'cash_transfer' AND source_reference = ? AND status = 'posted' AND reversal_of_id IS NULL", [$t, $p['id'], $x['reference']])->fetchColumn();
    $o = static fn(array $p): array => ['journal' => $j, 'date' => $day['business_date'], 'type' => 'transfer', 'source' => 'cash_transfer', 'reference' => $ref, 'maker' => $maker, 'approver' => (int) $me['id'], 'reversal_of' => $leg($p), 'reason' => $why];
    if ($to['kind'] !== 'bank') { move_cash($t, $to['row'], $ts, 'out', $n, $o($to)); } if ($from['kind'] !== 'bank') { move_cash($t, $from['row'], $fs, 'in', $n, $o($from)); }
    q("INSERT INTO cash_transfers (tenant_id, branch_id, reference, txn_date, currency, amount, status, journal_entry_id, reversal_of_id, reversal_reason, created_by, approved_by, approved_at, posted_by, from_cash_account_id, from_bank_account_id, to_cash_account_id, to_bank_account_id, transfer_type, purpose) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?, UTC_TIMESTAMP(), ?,?,?,?,?,?,?)", [$t, $x['branch_id'], $ref, $day['business_date'], $x['currency'], $n, $j, $id, $why, $maker, $me['id'], $me['id'], $x['to_cash_account_id'], $x['to_bank_account_id'], $x['from_cash_account_id'], $x['from_bank_account_id'], $x['transfer_type'], mb_substr('Reversal of ' . $x['reference'], 0, 200)]); $new = (int) $GLOBALS['db']->lastInsertId();
    q("UPDATE cash_transfers SET status = 'reversed' WHERE tenant_id = ? AND id = ?", [$t, $id]); audit('cash_transfer.reversed', 'success', ['branch_id' => $x['branch_id'], 'target_type' => 'cash_transfer', 'target_id' => $id, 'reason' => $why, 'after' => ['reversal' => $ref, 'row' => $new, 'journal' => $j]]); return $ref;
}

const TRANSFER_SQL = "SELECT x.*, COALESCE(a.name, CONCAT(p.bank_name, ' •••• ', RIGHT(p.account_number, 4))) AS from_name, COALESCE(z.name, CONCAT(o.bank_name, ' •••• ', RIGHT(o.account_number, 4))) AS to_name, a.cash_type AS from_type, z.cash_type AS to_type, a.branch_id AS from_branch, z.branch_id AS to_branch, IF(a.cash_type = 'till', a.custodian_user_id, NULL) AS from_holder, IF(z.cash_type = 'till', z.custodian_user_id, NULL) AS to_holder, b.name AS branch, m.full_name AS maker, v.full_name AS approver, d.full_name AS sender, r.full_name AS receiver, k.full_name AS closer
    FROM cash_transfers x JOIN branches b ON b.tenant_id = x.tenant_id AND b.id = x.branch_id LEFT JOIN cash_accounts a ON a.tenant_id = x.tenant_id AND a.id = x.from_cash_account_id LEFT JOIN cash_accounts z ON z.tenant_id = x.tenant_id AND z.id = x.to_cash_account_id LEFT JOIN bank_accounts p ON p.tenant_id = x.tenant_id AND p.id = x.from_bank_account_id LEFT JOIN bank_accounts o ON o.tenant_id = x.tenant_id AND o.id = x.to_bank_account_id
    LEFT JOIN users m ON m.tenant_id = x.tenant_id AND m.id = x.created_by LEFT JOIN users v ON v.tenant_id = x.tenant_id AND v.id = x.approved_by LEFT JOIN users d ON d.tenant_id = x.tenant_id AND d.id = x.dispatched_by LEFT JOIN users r ON r.tenant_id = x.tenant_id AND r.id = x.received_by LEFT JOIN users k ON k.tenant_id = x.tenant_id AND k.id = x.closed_by";
/** The transfers this person may see: those of their branches when they work with the vaults, and always those of their own till or made by them. */
function transfers_seen(): array
{
    $me = (int) $GLOBALS['kudixAccount']['id']; $own = '(x.created_by = ? OR (a.cash_type = \'till\' AND a.custodian_user_id = ?) OR (z.cash_type = \'till\' AND z.custodian_user_id = ?))'; if (!sees_vaults()) { return [$own, [$me, $me, $me]]; }
    $s = $GLOBALS['kudixAccount']['permissions']['cash.view']; [$w, $p] = branch_filter($s, 'x.branch_id'); [$w2, $p2] = branch_filter($s, 'z.branch_id'); return ["($w OR $w2 OR $own)", [...$p, ...$p2, $me, $me, $me]];
}
/** The next step of a waiting transfer that this person can take: approve, send, slip, receive, or nothing. */
function transfer_step(int $t, array $x): string
{
    $from = ['kind' => $x['from_type'] ?? 'bank', 'branch' => $x['from_branch'] === null ? null : (int) $x['from_branch'], 'holder' => $x['from_holder'] === null ? null : (int) $x['from_holder']]; $to = ['kind' => $x['to_type'] ?? 'bank', 'branch' => $x['to_branch'] === null ? null : (int) $x['to_branch'], 'holder' => $x['to_holder'] === null ? null : (int) $x['to_holder']];
    if ($x['status'] === 'pending_approval') { $r = one("SELECT * FROM approval_requests WHERE tenant_id = ? AND subject_type = 'cash_transfer' AND subject_id = ? AND status = 'pending' ORDER BY id DESC LIMIT 1", [$t, $x['id']]); return $r !== null && approval_block($t, $r) === null ? 'approve' : ''; }
    if ($x['status'] === 'approved') { return may_send($x, $from, $to) ? 'send' : ''; } if ($x['status'] !== 'dispatched') { return ''; }
    if ($to['kind'] === 'bank' && $x['slip_path'] === null) { return may_send($x, $from, $to) ? 'slip' : ''; } return may_receive($x, $from, $to) ? 'receive' : '';
}
const STEP_WORDS = ['approve' => 'Approve or reject', 'send' => 'Send', 'slip' => 'Add bank slip', 'receive' => 'Receive'];

// ------------------------------------------------------------ Differences
/** Starts looking into a difference. Management decides later what becomes of it; nobody's pay is touched by the system. */
function open_case(int $t, array $day, array $cash, string $kind, string $amount, ?int $session, ?int $count, ?int $journal, string $why): int
{
    $me = $GLOBALS['kudixAccount']; $staff = $cash['cash_type'] === 'till' && $cash['custodian_user_id'] !== null ? (int) $cash['custodian_user_id'] : null; $ref = tenant_number($t, 'cash_case', 'DC-');
    q('INSERT INTO cash_cases (tenant_id, branch_id, reference, cash_account_id, teller_session_id, cash_count_id, journal_entry_id, business_date, kind, amount, staff_user_id, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)', [$t, $cash['branch_id'], $ref, $cash['id'], $session, $count, $journal, $day['business_date'], $kind, $amount, $staff, $me['id']]); $id = (int) $GLOBALS['db']->lastInsertId();
    if ($why !== '') { case_note($t, $id, 'note', $why); } audit('cash_case.opened', 'success', ['branch_id' => $cash['branch_id'], 'target_type' => 'cash_case', 'target_id' => $id, 'after' => ['reference' => $ref, 'kind' => $kind, 'amount' => $amount, 'cash' => $cash['name']]]);
    $say = ucfirst($kind) . ' of ' . money($amount, $day['currency']) . ' in ' . $cash['name'] . '.'; if ($staff !== null && $staff !== (int) $me['id']) { notify_user($t, $staff, 'Explain a cash difference', $say . ' Write what you know about it.', "cash_case.php?id=$id"); } notify_holders($t, ['cash.approve'], (int) $cash['branch_id'], 'A cash difference to look into', $say, "cash_case.php?id=$id", (int) $me['id']); return $id;
}
function case_note(int $t, int $case, string $kind, string $body, ?array $file = null): void
{
    q('INSERT INTO cash_case_notes (tenant_id, cash_case_id, kind, body, file_path, file_name, file_sha256, created_by) VALUES (?,?,?,?,?,?,?,?)', [$t, $case, $kind, mb_substr($body, 0, 1000), $file['storage_path'] ?? null, $file['original_name'] ?? null, $file['sha256'] ?? null, $GLOBALS['kudixAccount']['id']]);
}
/** A difference that is now in the books. When a count found it first, it belongs to that case. */
function book_case(int $t, array $day, array $cash, string $kind, string $amount, ?int $session, int $journal, string $why): int
{
    $k = one("SELECT id, reference FROM cash_cases WHERE tenant_id = ? AND cash_account_id = ? AND kind = ? AND amount = ? AND journal_entry_id IS NULL AND status <> 'resolved' ORDER BY id LIMIT 1 FOR UPDATE", [$t, $cash['id'], $kind, $amount]); if ($k === null) { return open_case($t, $day, $cash, $kind, $amount, $session, null, $journal, $why); }
    q('UPDATE cash_cases SET journal_entry_id = ? WHERE tenant_id = ? AND id = ?', [$journal, $t, $k['id']]); case_note($t, (int) $k['id'], 'adjustment', 'The ' . $kind . ' is now in the books. ' . $why); audit('cash_case.booked', 'success', ['branch_id' => $cash['branch_id'], 'target_type' => 'cash_case', 'target_id' => (int) $k['id'], 'after' => ['reference' => $k['reference'], 'journal' => $journal]]); return (int) $k['id'];
}
/** Whether this person may look into a difference and propose what becomes of it. Never about their own till. */
function may_look(array $k): bool { $b = (int) $k['branch_id']; return (int) $k['staff_user_id'] !== (int) $GLOBALS['kudixAccount']['id'] && (reaches('cash.transfer', $b) || reaches('cash.approve', $b) || reaches('teller_sessions.approve', $b)); }
/** Whether this person may decide it: a manager who neither proposed it nor holds the till. */
function may_decide(array $k): bool { return (int) $k['proposed_by'] !== (int) $GLOBALS['kudixAccount']['id'] && (int) $k['staff_user_id'] !== (int) $GLOBALS['kudixAccount']['id'] && reaches('cash.approve', (int) $k['branch_id']); }
/**
 * What the decision about a difference does to the books: [kind of entry, words for the person who decides].
 * In the books already: the amount waits on the account for shortages or overages and leaves it now. Not yet: the till or vault still shows cash that is not there, or too little.
 */
function case_effect(array $k): array
{
    $in = $k['journal_entry_id'] !== null; $n = money($k['amount']); $short = $k['kind'] === 'shortage';
    return match ($k['proposal']) {
        'written_off' => ['cost', "$n becomes a cost of the institution."], 'kept' => ['income', "$n becomes other income of the institution."], 'entry' => ['', 'Nothing more changes in the books. The approved accounting entry under Shortages and overages settled it.'],
        default => $in ? ['vault', $short ? "$n goes back into the vault. The cash must be there." : "$n is taken out of the vault."] : ['', 'Nothing changes in the books, because this difference was never entered there. Count again afterwards.'] };
}
/** What still stands in the books for a difference, or null when it was never entered there: [amount, ledger account, till session]. */
function case_left(int $t, array $k): ?array
{
    if ($k['journal_entry_id'] === null) { return null; } $w = one("SELECT gl_account_id, subledger_id FROM journal_lines WHERE tenant_id = ? AND journal_entry_id = ? AND subledger_type = 'teller_session' LIMIT 1", [$t, $k['journal_entry_id']]); need($w !== null, 'The entry of this difference was not found.');
    $left = (string) q("SELECT COALESCE(SUM(l.debit - l.credit), 0) FROM journal_lines l JOIN journal_entries e ON e.tenant_id = l.tenant_id AND e.id = l.journal_entry_id AND e.status = 'posted' WHERE l.tenant_id = ? AND l.gl_account_id = ? AND l.branch_id = ? AND l.subledger_type = 'teller_session' AND l.subledger_id = ?", [$t, $w['gl_account_id'], $k['branch_id'], $w['subledger_id']])->fetchColumn();
    return [$k['kind'] === 'shortage' ? $left : bcmul($left, '-1', 4), (int) $w['gl_account_id'], (int) $w['subledger_id']];
}
/** 'An accounting entry already settled it' is true only when nothing is left of the difference. */
function entry_settled(int $t, array $k): void { $l = case_left($t, $k); need($l !== null && bccomp($l[0], '0', 4) === 0, 'No accounting entry has settled this difference yet. It is made under Shortages and overages, and needs approval.'); }
/** Management decides. The entry is posted with the name of the proposer and of the approver. Nothing is ever taken from anybody's pay. */
function decide_case(int $t, array $day, int $id, string $why): string
{
    $k = one('SELECT * FROM cash_cases WHERE tenant_id = ? AND id = ?', [$t, $id]); need($k !== null && $k['status'] === 'proposed', 'This difference does not wait for a decision.'); $b = (int) $k['branch_id']; $n = $k['amount']; $short = $k['kind'] === 'shortage'; [$do] = case_effect($k); $me = $GLOBALS['kudixAccount']; $cash = null; $s = null; $j = null;
    if ($do === 'vault') { $v = one("SELECT id FROM cash_accounts WHERE tenant_id = ? AND branch_id = ? AND cash_type = 'vault' AND is_active = 1 ORDER BY id = ? DESC, id LIMIT 1", [$t, $b, $k['cash_account_id']]); need($v !== null, 'This branch has no vault in use.'); $cash = lock_cash($t, (int) $v['id']); }
    elseif ($do !== '' && $k['journal_entry_id'] === null) { $cash = lock_cash($t, (int) $k['cash_account_id']); if ($cash['cash_type'] === 'till') { $s = till_session($t, (int) $cash['id']); need($s !== null && $s['business_date'] === $day['business_date'], $cash['name'] . ' must be open today for this entry.'); } }
    $k = one('SELECT * FROM cash_cases WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($k['status'] === 'proposed', 'This difference was decided in the meantime.'); need(may_decide($k), 'Someone else must decide this difference.'); if ($k['proposal'] === 'entry') { entry_settled($t, $k); }
    if ($do !== '') {
        $line = static fn(string $sign, int $gl, ?string $type = null, ?int $sub = null): array => [$b, $gl, ($sign === '-' ? '-' : '') . $n, null, $type, $sub]; $end = $do === 'vault' ? null : gl_account($t, $do === 'cost' ? 'cash.shortage_expense' : 'income.other', $day['business_date'], $b);
        if ($k['journal_entry_id'] !== null) {
            [$left, $gl, $session] = case_left($t, $k); need(one("SELECT l.id FROM journal_lines l JOIN journal_entries e ON e.tenant_id = l.tenant_id AND e.id = l.journal_entry_id AND e.status = 'pending_approval' WHERE l.tenant_id = ? AND l.gl_account_id = ? AND l.subledger_type = 'teller_session' AND l.subledger_id = ? LIMIT 1", [$t, $gl, $session]) === null, 'An accounting entry for this difference still waits for approval. Decide that first.'); need(bccomp($left, $n, 4) >= 0, 'Part of this difference was already cleared in the accounts. Clear the rest there too, and then propose that an accounting entry settled it.');
            $a = $line($short ? '-' : '+', $gl, 'teller_session', $session); $z = $end !== null ? $line($short ? '+' : '-', $end) : $line($short ? '+' : '-', (int) $cash['gl_account_id'], 'cash_account', (int) $cash['id']);
        } else { $a = $line($short ? '-' : '+', (int) $cash['gl_account_id'], 'cash_account', (int) $cash['id']); $z = $line($short ? '+' : '-', (int) $end); }
        $j = post_journal($t, ['branch' => $b, 'date' => $day['business_date'], 'currency' => $day['currency'], 'source' => 'cash', 'reference' => $k['reference'], 'description' => ucfirst($k['kind']) . ' settled: ' . lcfirst(CASE_ENDS[$k['proposal']]), 'maker' => (int) $k['proposed_by'], 'approver' => (int) $me['id']], $z[2][0] === '-' ? [$a, $z] : [$z, $a]);
        if ($cash !== null) { move_cash($t, $cash, $s, ($do === 'vault') === $short ? 'in' : 'out', $n, ['journal' => $j, 'date' => $day['business_date'], 'type' => 'difference', 'source' => 'cash_case', 'reference' => $k['reference'], 'maker' => (int) $k['proposed_by'], 'approver' => (int) $me['id'], 'notes' => $why]); }
    }
    q("UPDATE cash_cases SET status = 'resolved', decided_by = ?, decided_at = UTC_TIMESTAMP(), journal_entry_id = COALESCE(journal_entry_id, ?) WHERE tenant_id = ? AND id = ?", [$me['id'], $j, $t, $id]); case_note($t, $id, 'decision', CASE_ENDS[$k['proposal']] . '. ' . $why);
    audit('cash_case.decided', 'success', ['branch_id' => $b, 'target_type' => 'cash_case', 'target_id' => $id, 'reason' => $why, 'after' => ['reference' => $k['reference'], 'decision' => $k['proposal'], 'amount' => $n, 'journal' => $j]]);
    foreach (array_unique(array_filter([(int) $k['proposed_by'], (int) $k['staff_user_id']])) as $u) { notify_user($t, $u, 'A cash difference was decided', $k['reference'] . ' of ' . money($n, $day['currency']) . ': ' . lcfirst(CASE_ENDS[$k['proposal']]) . '.', "cash_case.php?id=$id"); } return 'Decided. ' . CASE_ENDS[$k['proposal']] . '.';
}
/** Differences this person may see: their own, and for the vault staff those of their branches. */
function cases_seen(): array { $me = (int) $GLOBALS['kudixAccount']['id']; if (!sees_vaults()) { return ['k.staff_user_id = ?', [$me]]; } [$w, $p] = branch_filter($GLOBALS['kudixAccount']['permissions']['cash.view'], 'k.branch_id'); return ["($w OR k.staff_user_id = ?)", [...$p, $me]]; }
// KUDIX:BLOCK TREASURY END

// KUDIX:BLOCK CUSTOMERS START
// Customer rules: who may see a record, form fields, duplicate checks and what KYC needs.

const CUSTOMER_TYPES = ['individual' => 'Individual', 'joint' => 'Joint', 'group' => 'Group', 'corporate' => 'Business or organisation'];
const ID_TYPES = ['ghana_card' => 'Ghana Card', 'passport' => 'Passport', 'voter_id' => 'Voter ID', 'driver_licence' => 'Driver\'s licence', 'other' => 'Other'];
const DOCUMENT_TYPES = ['ghana_card' => 'Ghana Card', 'passport' => 'Passport', 'voter_id' => 'Voter ID', 'driver_licence' => 'Driver\'s licence', 'proof_of_address' => 'Proof of address', 'signature' => 'Signature', 'registration' => 'Registration certificate', 'resolution' => 'Resolution or mandate', 'other' => 'Other'];
const CONSENT_TYPES = ['data_processing' => 'Keeping and using personal data', 'sms' => 'SMS messages', 'email' => 'Email messages'];

function find_customer(int $t, int $id, string $scope, bool $lock = false): ?array { [$w, $p] = customer_filter($scope); return one("SELECT c.* FROM customers c WHERE c.tenant_id = ? AND c.id = ? AND $w" . ($lock ? ' FOR UPDATE' : ''), [$t, $id, ...$p]); }
/** Finds the customer for new business by name, number or phone. Each result opens $page for that customer. $more adds a column: it gets the rows and gives [heading, [customer id => [cell, what stands in place of Choose, or null]]]. */
function pick_customer(int $t, string $scope, string $page, string $find, ?callable $more = null): void
{
    [$w, $p] = customer_filter($scope); $p = [$t, ...$p]; if ($find !== '') { $phone = parse_phone($find) ?? $find; $w .= ' AND (c.display_name LIKE ? OR c.customer_number LIKE ? OR c.phone = ? OR c.alt_phone = ? OR c.loan_account_number = ? OR c.id IN (SELECT z.customer_id FROM savings_accounts z WHERE z.tenant_id = c.tenant_id AND z.account_number = ?))'; $like = '%' . addcslashes($find, '%_\\') . '%'; array_push($p, $like, $like, $phone, $phone, $find, $find); }
    $rows = q("SELECT c.id, c.display_name, c.customer_number, c.phone, c.kyc_status, b.name AS branch FROM customers c JOIN branches b ON b.tenant_id = c.tenant_id AND b.id = c.branch_id WHERE c.tenant_id = ? AND c.status IN ('active','pending') AND $w ORDER BY " . ($find === '' ? 'c.id DESC' : 'c.display_name') . ' LIMIT 20', $p)->fetchAll();
    echo '<section class="k-panel"><div class="k-panel-head"><h2>Choose the customer</h2>' . (can('customers.create') ? '<a class="btn btn-outline-primary" href="customer_add.php">Add a new customer</a>' : '') . '</div><form class="k-filters k-pick" method="get" role="search">' . field('number', 'Name, customer or account number, or phone', $find, 'search', ['maxlength' => 40, 'autofocus' => true]) . '<button class="btn btn-primary">Search</button></form>';
    [$head, $extra] = $more !== null && $rows !== [] ? $more($rows) : ['', []];
    if ($rows === []) { echo '<p class="k-empty">' . ($find === '' ? 'No customers yet.' : 'No customer matches.') . '</p>'; }
    else { echo '<h3 class="h6 mt-3">' . ($find === '' ? 'Newest customers' : (count($rows) === 20 ? 'First 20 matches' : 'Matches')) . '</h3><div class="table-responsive"><table class="table"><thead><tr><th>Customer</th><th>Phone</th><th>Branch</th><th>KYC</th>' . ($head !== '' ? '<th>' . e($head) . '</th>' : '') . '<th></th></tr></thead><tbody>'; foreach ($rows as $r) { [$cell, $instead] = $extra[(int) $r['id']] ?? ['', null]; echo '<tr><td>' . who($r['id'], $r['display_name'], $r['customer_number'], "$page?customer=" . $r['id']) . '</td><td>' . e($r['phone'] ?? '-') . '</td><td>' . e($r['branch']) . '</td><td>' . badge($r['kyc_status']) . '</td>' . ($head !== '' ? "<td>$cell</td>" : '') . '<td>' . ($instead ?? '<a class="btn btn-sm btn-primary" href="' . "$page?customer=" . (int) $r['id'] . '">Choose<span class="visually-hidden"> ' . e($r['display_name']) . '</span></a>') . '</td></tr>'; } echo '</tbody></table></div>'; }
    echo '</section>';
}
/** The customer that a phone number, customer number or account number points at, when there is exactly one. Names are chosen from the list. */
function customer_by(int $t, string $scope, string $text): ?int
{
    if ($text === '') { return null; } $digits = preg_replace('/\D/', '', $text); $long = strlen($digits) >= 10; $phone = parse_phone($text) ?? $text; [$w, $p] = customer_filter($scope);
    $r = q("SELECT c.id FROM customers c WHERE c.tenant_id = ? AND c.status IN ('active','pending') AND $w AND (c.customer_number = ? OR c.phone = ? OR c.alt_phone = ?" . ($long ? ' OR c.loan_account_number = ? OR c.id IN (SELECT z.customer_id FROM savings_accounts z WHERE z.tenant_id = c.tenant_id AND z.account_number = ?)' : '') . ') LIMIT 2', [$t, ...$p, strtoupper($text), $phone, $phone, ...($long ? [$digits, $digits] : [])])->fetchAll();
    return count($r) === 1 ? (int) $r[0]['id'] : null;
}
/** The area and the officer in charge of a customer, for a list of facts. */
function officer_facts(int $t, int $customer): string
{
    $x = one('SELECT a.name AS area, u.full_name AS officer FROM customers c LEFT JOIN areas a ON a.tenant_id = c.tenant_id AND a.id = c.area_id LEFT JOIN users u ON u.tenant_id = c.tenant_id AND u.id = c.assigned_officer_id WHERE c.tenant_id = ? AND c.id = ?', [$t, $customer]) ?? [];
    return '<dt>Area</dt><dd>' . e($x['area'] ?? 'None') . '</dd><dt>Officer in charge</dt><dd>' . e($x['officer'] ?? 'None') . '</dd>';
}
/** Branches where the person may start new business. */
function working_branches(int $t, string $scope): array { [$w, $p] = branch_filter($scope === 'own' ? 'branch' : $scope, 'id'); return array_column(q("SELECT id, name FROM branches WHERE tenant_id = ? AND status = 'active' AND $w ORDER BY is_head_office DESC, name", [$t, ...$p])->fetchAll(), 'name', 'id'); }
function staff_in(int $t, int $branch): array { return array_column(q("SELECT u.id, u.full_name FROM users u JOIN user_branches b ON b.tenant_id = u.tenant_id AND b.user_id = u.id AND b.branch_id = ? WHERE u.tenant_id = ? AND u.status = 'active' ORDER BY u.full_name", [$branch, $t])->fetchAll(), 'full_name', 'id'); }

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
    $at = []; foreach (q('SELECT name, cashier_user_id, agent_user_id FROM areas WHERE tenant_id = ? AND is_active = 1 ORDER BY name', [(int) $GLOBALS['kudixAccount']['tenant_id']]) as $a) { foreach (array_unique(array_filter([(int) $a['cashier_user_id'], (int) $a['agent_user_id']])) as $u) { $at[$u][] = $a['name']; } }
    foreach ($officers as $id => &$n) { $n .= ' (' . (isset($at[$id]) ? implode(', ', $at[$id]) : 'no area yet') . ')'; } unset($n); return $officers;
}
/** The area list and the officer list. Choosing an area chooses its officer and branch, and choosing an officer first chooses their area. */
function area_inputs(array $areas, array $officers, array $v, bool $must = true): string
{
    $map = array_map(static fn($a) => [$a['cashier'] !== null ? (int) $a['cashier_user_id'] : 0, (int) $a['branch_id']], $areas); $names = array_map(static fn($a) => $a['name'] . ', ' . $a['branch'], $areas);
    return '<div class="k-grid" data-areas="' . e((string) json_encode($map === [] ? new stdClass() : $map)) . '">' . choice('area_id', 'Area', ['' => 'Choose the area'] + $names, $v['area_id'] ?? '', ['required' => $must], 'The officer of the area is chosen for you') . choice('officer', 'Officer', ['' => 'Officer of the area'] + officer_names($officers), $v['officer'] ?? '', [], 'Every officer, with the areas where they work') . '</div>';
}
/** Reads the area and officer. The officer of the area is used when none is chosen. Returns [area or null, officer ID or null, branch ID or null]. */
function area_values(int $t, array $areas): array
{
    $area = (int) input('area_id', 20); $o = (int) input('officer', 20); need($area === 0 || isset($areas[$area]), 'Choose an area from the list.'); $a = $areas[$area] ?? null; if ($o === 0 && $a !== null && $a['cashier'] !== null) { $o = (int) $a['cashier_user_id']; }
    need($o === 0 || isset(officers($t)[$o]), 'Choose an officer who is active.'); return [$a, $o ?: null, $a === null ? null : (int) $a['branch_id']];
}
const GUARANTOR_FIELDS = ['full_name' => ['Full name', 150], 'phone' => ['Phone', 25], 'alt_phone' => ['Second phone (optional)', 25], 'relationship' => ['Relationship to the customer', 60], 'id_type' => ['ID type', 40], 'id_number' => ['ID number', 60], 'occupation' => ['Occupation', 100], 'workplace' => ['Place of work (optional)', 150], 'address' => ['House or area where they live', 255]];
/** Form for a guarantor. $v holds values by column name. */
function guarantor_inputs(array $v = [], bool $pictures = true, string $photo = 'g_photo'): string
{
    $o = ''; foreach (GUARANTOR_FIELDS as $k => [$l, $max]) { $o .= $k === 'id_type' ? choice('g_id_type', $l, ['' => 'Choose'] + ID_TYPES, $v[$k] ?? '') : field('g_' . $k, $l, $v[$k] ?? '', str_contains($k, 'phone') ? 'tel' : 'text', ['maxlength' => $max]); }
    return '<div class="k-grid">' . $o . ($pictures ? field($photo, 'Picture of the guarantor', '', 'file', ['accept' => 'image/png,image/jpeg', 'data-shrink' => 800], 'JPG or PNG, up to 2 MB') : '') . '</div>';
}
/** Reads and checks a guarantor. Returns the columns, or null when nothing was entered. */
function guarantor_values(?array $from = null): ?array
{
    $v = []; foreach (GUARANTOR_FIELDS as $k => [, $max]) { $v[$k] = input('g_' . $k, $max, $from) ?: null; } if (array_filter($v) === []) { return null; }
    need(mb_strlen((string) $v['full_name']) >= 3, 'Enter the guarantor\'s full name.'); $v['phone'] = parse_phone((string) $v['phone']); need($v['phone'] !== null, 'Enter a valid phone number for the guarantor.'); if ($v['alt_phone'] !== null) { $v['alt_phone'] = parse_phone($v['alt_phone']); need($v['alt_phone'] !== null, 'Enter a valid second phone number for the guarantor.'); }
    need($v['relationship'] !== null, 'Say how the guarantor is related to the customer.'); need($v['id_type'] !== null && isset(ID_TYPES[$v['id_type']]) && $v['id_number'] !== null, 'Enter the guarantor\'s ID type and ID number.'); $v['id_number'] = strtoupper(preg_replace('/\s+/', '', $v['id_number'])); need($v['id_type'] !== 'ghana_card' || preg_match('/^[A-Z]{3}-\d{9}-\d$/', $v['id_number']) === 1, 'The guarantor\'s Ghana Card number looks like GHA-123456789-0.');
    need($v['occupation'] !== null && $v['address'] !== null, 'Enter the guarantor\'s occupation and where they live.'); return $v;
}
/** Saves a guarantor of a customer. Returns the ID. */
function add_guarantor(int $t, int $customer, array $v, ?string $photo): int
{
    $own = one('SELECT phone, alt_phone FROM customers WHERE tenant_id = ? AND id = ?', [$t, $customer]); need(!in_array($v['phone'], [$own['phone'], $own['alt_phone']], true), 'The guarantor must be another person, with their own phone number.');
    need(one('SELECT id FROM customer_guarantors WHERE tenant_id = ? AND customer_id = ? AND is_active = 1 AND phone = ? LIMIT 1', [$t, $customer, $v['phone']]) === null, 'This guarantor is already recorded.'); $v = ['tenant_id' => $t, 'customer_id' => $customer, 'photo_path' => $photo, 'created_by' => (int) $GLOBALS['kudixAccount']['id']] + $v;
    q('INSERT INTO customer_guarantors (' . implode(', ', array_keys($v)) . ') VALUES (' . implode(',', array_fill(0, count($v), '?')) . ')', array_values($v)); return (int) $GLOBALS['db']->lastInsertId();
}
/** Round picture of a guarantor, or their initials. $kind is guarantor (of a customer) or loan_guarantor (on an application). */
function guarantor_face(array $g, string $kind = 'guarantor'): string 
{
    $url = 'download.php?type=' . $kind . '&amp;id=' . (int) $g['id']; $face = '<span class="k-face is-f' . crc32((string) $g['full_name']) % 5 . '" aria-hidden="true">' . e(initials((string) $g['full_name'])) . ($g['photo_path'] !== null ? '<img src="' . $url . '&amp;size=s" alt="" width="36" height="36" loading="lazy" decoding="async">' : '') . '</span>';
    return $g['photo_path'] !== null ? '<a href="' . $url . '" target="_blank" rel="noopener" aria-label="Picture of ' . e($g['full_name']) . '">' . $face . '</a>' : $face;
}

/** Reads and checks the form, or one row of an imported file. Returns [customers columns, individual or corporate columns]. */
function customer_values(string $type, ?array $from = null): array
{
    $v = static fn(string $k, int $max = 100): ?string => input($k, $max, $from) === '' ? null : input($k, $max, $from);
    $phone = static function (string $k, string $what) use ($v): ?string { $x = $v($k, 25); return $x === null ? null : (parse_phone($x) ?? (preg_match('/^\+[1-9]\d{7,14}$/', str_replace(' ', '', $x)) ? str_replace(' ', '', $x) : throw new DomainException("Enter a valid $what, for example 024 412 3456."))); };
    $date = static function (string $k, string $what) use ($v): ?string { $x = $v($k, 10); need($x === null || parse_date($x) !== null, "Enter a valid $what."); return $x; };
    $today = gmdate('Y-m-d'); $about = null;
    $main = ['phone' => $phone('phone', 'phone number'), 'alt_phone' => $phone('alt_phone', 'second phone number'), 'email' => $v('email', 190) === null ? null : mb_strtolower((string) $v('email', 190)), 'classification' => $v('classification', 60)];
    need($main['phone'] !== null, 'Enter a phone number.'); need($main['email'] === null || filter_var($main['email'], FILTER_VALIDATE_EMAIL) !== false, 'Enter a valid email address.');
    if ($type === 'individual') {
        $about = ['title' => $v('title', 20), 'first_name' => $v('first_name', 80), 'middle_name' => $v('middle_name', 80), 'last_name' => $v('last_name', 80), 'gender' => $v('gender', 20), 'date_of_birth' => $date('date_of_birth', 'date of birth'), 'marital_status' => $v('marital_status', 30), 'nationality' => $v('nationality', 60), 'id_type' => $v('id_type', 40), 'id_number' => $v('id_number', 60),
            'id_issued_on' => $date('id_issued_on', 'issue date'), 'id_expires_on' => $date('id_expires_on', 'expiry date'), 'occupation' => $v('occupation'), 'employer' => $v('employer', 150), 'monthly_income' => null];
        need($about['first_name'] !== null && $about['last_name'] !== null, 'Enter the first name and the last name.'); need($about['date_of_birth'] === null || ($about['date_of_birth'] <= $today && $about['date_of_birth'] > '1900-01-01'), 'Check the date of birth.');
        if ($v('monthly_income', 20) !== null) { $about['monthly_income'] = parse_money((string) $v('monthly_income', 20)) ?? throw new DomainException('Enter the monthly income as an amount.'); }
        need(($about['id_type'] === null) === ($about['id_number'] === null), 'Enter both the ID type and the ID number.'); need($about['id_type'] === null || isset(ID_TYPES[$about['id_type']]), 'Choose an ID type.');
        if ($about['id_number'] !== null) { $about['id_number'] = strtoupper(preg_replace('/\s+/', '', $about['id_number'])); need($about['id_type'] !== 'ghana_card' || preg_match('/^[A-Z]{3}-\d{9}-\d$/', $about['id_number']) === 1, 'A Ghana Card number looks like GHA-123456789-0.'); }
        $main['display_name'] = trim(implode(' ', array_filter([$about['first_name'], $about['middle_name'], $about['last_name']])));
    } elseif ($type === 'corporate') {
        $about = ['registered_name' => $v('registered_name', 190), 'registration_number' => $v('registration_number', 60), 'tax_number' => $v('tax_number', 60), 'business_type' => $v('business_type', 80), 'industry' => $v('industry', 80), 'registered_on' => $date('registered_on', 'registration date'), 'contact_person' => $v('contact_person', 150), 'contact_phone' => $phone('contact_phone', 'contact phone number')];
        need($about['registered_name'] !== null, 'Enter the registered name.'); if ($about['registration_number'] !== null) { $about['registration_number'] = strtoupper(preg_replace('/\s+/', '', $about['registration_number'])); }
        $main['display_name'] = $about['registered_name'];
    } else { $main['display_name'] = $v('display_name', 190); need($main['display_name'] !== null && mb_strlen($main['display_name']) >= 3, 'Enter a name for the ' . $type . ' customer.'); }
    return [$main, $about];
}
/** Reads an address, or null when it is empty. */
function address_values(?array $from = null): ?array
{
    $a = []; foreach (['line1' => 255, 'landmark' => 255, 'city' => 80, 'district' => 80, 'region' => 80, 'ghanapost_gps' => 20] as $k => $max) { $a[$k] = input($k, $max, $from) ?: null; }
    if (array_filter($a) === []) { return null; }
    need($a['line1'] !== null, 'Enter the street or area of the address.'); if ($a['ghanapost_gps'] !== null) { $a['ghanapost_gps'] = strtoupper($a['ghanapost_gps']); need(preg_match('/^[A-Z][A-Z0-9]-\d{3,4}-\d{4}$/', $a['ghanapost_gps']) === 1, 'Enter a GhanaPost GPS address such as GA-183-8164.'); }
    return $a;
}
function customer_inputs(string $type, array $v): string
{
    $f = static fn(string $k, string $l, int $max = 100, string $kind = 'text', array $x = [], string $help = '') => field($k, $l, $v[$k] ?? '', $kind, ($kind === 'date' ? [] : ['maxlength' => $max]) + $x, $help); $o = $extra = '';
    if ($type === 'individual') {
        $o .= '<h2>Person</h2><div class="k-grid">' . $f('first_name', 'First name', 80, 'text', ['required' => true]) . $f('last_name', 'Last name', 80, 'text', ['required' => true]) . $f('date_of_birth', 'Date of birth', 10, 'date') . choice('gender', 'Gender (optional)', ['' => 'Not given', 'female' => 'Female', 'male' => 'Male', 'other' => 'Other'], $v['gender'] ?? '') . '</div>'
            . '<h2>Identification</h2><div class="k-grid">' . choice('id_type', 'ID type', ['' => 'Not given yet'] + ID_TYPES, $v['id_type'] ?? '') . $f('id_number', 'ID number', 60, 'text', [], 'Ghana Card: GHA-123456789-0') . '</div>';
        $extra = '<div class="k-grid">' . $f('title', 'Title', 20) . $f('middle_name', 'Middle names', 80) . choice('marital_status', 'Marital status', ['' => 'Not given', 'single' => 'Single', 'married' => 'Married', 'divorced' => 'Divorced', 'widowed' => 'Widowed'], $v['marital_status'] ?? '') . $f('nationality', 'Nationality', 60) . $f('id_issued_on', 'ID issued on', 10, 'date') . $f('id_expires_on', 'ID expires on', 10, 'date') . $f('occupation', 'Occupation') . $f('employer', 'Employer or business', 150) . field('monthly_income', 'Monthly income', isset($v['monthly_income']) && is_numeric($v['monthly_income']) ? money($v['monthly_income']) : ($v['monthly_income'] ?? ''), 'text', ['inputmode' => 'decimal', 'maxlength' => 20]) . '</div>';
    } elseif ($type === 'corporate') {
        $o .= '<h2>Organisation</h2><div class="k-grid">' . $f('registered_name', 'Registered name', 190, 'text', ['required' => true]) . $f('registration_number', 'Registration number', 60) . $f('tax_number', 'Tax number (optional)', 60) . $f('business_type', 'Type of organisation (optional)', 80) . $f('industry', 'Industry (optional)', 80) . $f('registered_on', 'Registered on (optional)', 10, 'date') . $f('contact_person', 'Contact person', 150) . $f('contact_phone', 'Contact person\'s phone', 25, 'tel') . '</div>';
    } else { $o .= '<h2>' . CUSTOMER_TYPES[$type] . ' customer</h2><div class="k-grid">' . $f('display_name', $type === 'joint' ? 'Name for this joint customer' : 'Group name', 190, 'text', ['required' => true], 'Register each member as an individual first. You add them on the next page.') . '</div>'; }
    // What is not needed stays folded away.
    return $o . '<h2>Contact</h2><div class="k-grid">' . $f('phone', 'Phone', 25, 'tel', ['required' => true]) . $f('alt_phone', 'Second phone (optional)', 25, 'tel') . '</div><details class="k-extra mb-3"><summary>More details (optional)</summary><div class="mt-3">' . $extra . '<div class="k-grid">' . $f('email', 'Email address', 190, 'email') . $f('classification', 'Classification', 60, 'text', [], 'Your own grouping, such as Trader or Salaried') . '</div></div></details>';
}
function address_inputs(array $v, bool $need = false): string
{
    $o = $more = ''; foreach (['line1' => ['Street or area', 255], 'city' => ['City or town (optional)', 80], 'ghanapost_gps' => ['GhanaPost GPS (optional)', 20], 'landmark' => ['Nearest landmark', 255], 'district' => ['District', 80], 'region' => ['Region', 80]] as $k => [$l, $max]) { $x = field($k, $l, $v[$k] ?? '', 'text', ['maxlength' => $max, 'required' => $need && $k === 'line1']); if (in_array($k, ['landmark', 'district', 'region'], true)) { $more .= $x; } else { $o .= $x; } }
    return '<div class="k-grid">' . $o . '</div><details class="k-extra mb-2"><summary>Landmark, district and region (optional)</summary><div class="k-grid mt-3">' . $more . '</div></details>';
}
/** Customers who look like the same person or organisation. The match is by ID, phone, or name with date of birth. */
function possible_duplicates(int $t, array $main, ?array $about, int $except = 0): array
{
    $w = ['c.phone IN (?, ?)', 'c.alt_phone IN (?, ?)']; $p = [$main['phone'], $main['alt_phone'] ?? $main['phone'], $main['phone'], $main['alt_phone'] ?? $main['phone']];
    if (($about['id_number'] ?? null) !== null) { $w[] = 'i.id_number = ?'; $p[] = $about['id_number']; }
    if (($about['date_of_birth'] ?? null) !== null) { $w[] = '(i.first_name = ? AND i.last_name = ? AND i.date_of_birth = ?)'; array_push($p, $about['first_name'], $about['last_name'], $about['date_of_birth']); }
    if (isset($about['registered_name'])) { $w[] = 'o.registered_name = ?'; $p[] = $about['registered_name']; if ($about['registration_number'] !== null) { $w[] = 'o.registration_number = ?'; $p[] = $about['registration_number']; } }
    return q('SELECT c.id, c.customer_number, c.display_name, c.phone, c.status, c.branch_id, b.name AS branch, i.id_number, o.registration_number FROM customers c JOIN branches b ON b.tenant_id = c.tenant_id AND b.id = c.branch_id LEFT JOIN customer_individuals i ON i.tenant_id = c.tenant_id AND i.customer_id = c.id LEFT JOIN customer_corporates o ON o.tenant_id = c.tenant_id AND o.customer_id = c.id WHERE c.tenant_id = ? AND c.id <> ? AND (' . implode(' OR ', $w) . ') ORDER BY c.id LIMIT 6', [$t, $except, ...$p])->fetchAll();
}
/** What is still missing before KYC can be submitted. */
function kyc_missing(int $t, array $c): array
{
    $id = (int) $c['id']; $m = []; $has = static fn(string $sql) => one($sql . ' LIMIT 1', [$t, $id]) !== null;
    if ($c['customer_type'] === 'individual') {
        $i = one('SELECT * FROM customer_individuals WHERE tenant_id = ? AND customer_id = ?', [$t, $id]);
        if ($i['date_of_birth'] === null) { $m[] = 'Date of birth'; } if ($i['id_number'] === null) { $m[] = 'ID type and number'; } elseif ($i['id_expires_on'] !== null && $i['id_expires_on'] < gmdate('Y-m-d')) { $m[] = 'An ID that has not expired'; }
        if (!$has("SELECT id FROM customer_contacts WHERE tenant_id = ? AND customer_id = ? AND contact_type = 'next_of_kin'")) { $m[] = 'Next of kin'; }
    } elseif ($c['customer_type'] === 'corporate') { $o = one('SELECT * FROM customer_corporates WHERE tenant_id = ? AND customer_id = ?', [$t, $id]); if ($o['registration_number'] === null) { $m[] = 'Registration number'; } if ($o['contact_person'] === null) { $m[] = 'Contact person'; } }
    else {
        $n = (int) q('SELECT COUNT(*) FROM customer_members WHERE tenant_id = ? AND customer_id = ? AND left_on IS NULL', [$t, $id])->fetchColumn(); if ($n < 2) { $m[] = 'At least two members'; }
        if ((int) q("SELECT COUNT(*) FROM customer_members m JOIN customers c ON c.tenant_id = m.tenant_id AND c.id = m.member_customer_id WHERE m.tenant_id = ? AND m.customer_id = ? AND m.left_on IS NULL AND c.kyc_status <> 'approved'", [$t, $id])->fetchColumn() > 0) { $m[] = 'Approved KYC for every member'; }
    }
    if (!$has('SELECT id FROM customer_addresses WHERE tenant_id = ? AND customer_id = ?')) { $m[] = 'Address'; }
    if (in_array($c['customer_type'], ['individual', 'corporate'], true) && !$has("SELECT id FROM customer_documents WHERE tenant_id = ? AND customer_id = ? AND status IN ('pending','approved') AND (expires_on IS NULL OR expires_on >= UTC_DATE())")) { $m[] = 'At least one document'; }
    $x = one("SELECT granted FROM customer_consents WHERE tenant_id = ? AND customer_id = ? AND consent_type = 'data_processing' ORDER BY id DESC LIMIT 1", [$t, $id]); if ($x === null || !$x['granted']) { $m[] = 'Consent to keep and use personal data'; }
    return $m;
}
/** Reads the next of kin as [name, relationship, phone], or null when none is given. */
function kin_values(?array $from = null): ?array
{
    $name = input('kin_name', 150, $from); $phone = input('kin_phone', 25, $from); if ($name === '' && $phone === '') { return null; }
    $phone = parse_phone($phone); need($name !== '' && $phone !== null, 'Enter the next of kin\'s name and a valid phone number.'); return [$name, input('kin_relationship', 60, $from) ?: null, $phone];
}
/** Registers one customer whose values are already checked. Call inside attempt(), after lock_tenant() and need_capacity(). $consent is where the customer agreed, or null. $similar holds the numbers of similar customers that a person looked at. */
function create_customer(int $t, array $day, int $branch, string $type, array $main, ?array $about, ?array $address, ?array $kin, ?string $consent, ?int $officer, array $similar, bool $sms = false, ?int $area = null): int
{
    $me = (int) $GLOBALS['kudixAccount']['id']; $add = static function (string $table, array $row): int { q("INSERT INTO $table (" . implode(', ', array_keys($row)) . ') VALUES (' . implode(',', array_fill(0, count($row), '?')) . ')', array_values($row)); return (int) $GLOBALS['db']->lastInsertId(); };
    $number = tenant_number($t, 'customer', 'C', 7); $id = $add('customers', ['tenant_id' => $t, 'branch_id' => $branch, 'customer_number' => $number, 'customer_type' => $type, 'joined_on' => $day['business_date'], 'created_by' => $me, 'assigned_officer_id' => $officer, 'area_id' => $area] + $main); open_customer_accounts($t, $day, $id, $branch, $main['display_name']);
    if ($about !== null) { $add($type === 'individual' ? 'customer_individuals' : 'customer_corporates', ['tenant_id' => $t, 'customer_id' => $id] + $about); }
    if ($address !== null) { $add('customer_addresses', ['tenant_id' => $t, 'customer_id' => $id, 'address_type' => $type === 'corporate' ? 'business' : 'residential', 'is_primary' => 1] + $address); }
    if ($kin !== null) { $add('customer_contacts', ['tenant_id' => $t, 'customer_id' => $id, 'contact_type' => 'next_of_kin', 'full_name' => $kin[0], 'relationship' => $kin[1], 'phone' => $kin[2]]); }
    if ($consent !== null) { $add('customer_consents', ['tenant_id' => $t, 'customer_id' => $id, 'consent_type' => 'data_processing', 'granted' => 1, 'channel' => $consent, 'recorded_by' => $me]); }
    if ($sms) { $add('customer_consents', ['tenant_id' => $t, 'customer_id' => $id, 'consent_type' => 'sms', 'granted' => 1, 'channel' => $consent ?? 'registration form', 'recorded_by' => $me]); }
    audit('customer.created', 'success', ['branch_id' => $branch, 'target_type' => 'customer', 'target_id' => $id, 'after' => ['number' => $number, 'name' => $main['display_name'], 'type' => $type, 'similar_customers_checked' => $similar]]);
    return $id;
}
function customer_photo(array $c): string { return $c['photo_path'] !== null ? '<img class="k-photo" src="download.php?type=customer_photo&amp;id=' . $c['id'] . '&amp;v=' . substr(md5($c['photo_path']), 0, 8) . '" alt="Photo of ' . e($c['display_name']) . '">' : '<div class="k-photo k-photo-none" aria-hidden="true"><i class="fa-solid fa-' . (in_array($c['customer_type'] ?? '', ['group', 'joint'], true) ? 'people-group' : 'user') . '"></i></div>'; }
// KUDIX:BLOCK CUSTOMERS END

// KUDIX:BLOCK CALLOVER START
// The call over report. Officers receive cash and enter it: guaranteed fund, loan repayments, and processing and application fees. The accountant counts the cash of every officer against these entries and confirms it.
// When cash is really missing, only the General Manager accepts the shortage, with a written reason.
// A loan paid from the guaranteed fund of the customer is on the report too. It is not cash, so nothing is handed in for it.
// An entry can be taken back until the day is closed, also when the till is closed or its cash is already in the vault; the cash then leaves the vault again and the confirmed cash goes down.
// An entry taken back on the same day counts for nothing. Taken back on a later day, it still counts on its own day and is subtracted on the later one.

/** SQL for the entries of one day, one row for each receipt. 'sign' is 1 (counts), 0 (cancelled the same day) or -1 (an older entry taken back on this day). 'by_id' is the officer who took the money. */
function call_over_rows(int $t, string $scope, string $date): array
{
    $me = (int) $GLOBALS['kudixAccount']['id']; $see = static function (string $x) use ($scope, $me): array { [$w, $p] = branch_filter($scope === 'own' ? 'branch' : $scope, "$x.branch_id"); return ["($w OR $x.created_by = ?)", [...$p, $me]]; }; [$w1, $p1] = $see('x'); [$w2, $p2] = $see('r'); [$w3, $p3] = $see('f');
    $sql = "SELECT 'gf' AS type, x.id, x.reference, COALESCE(x.transfer_group, x.reference) AS receipt, x.posted_at, x.amount, 'cash' AS method, x.status, x.created_by AS by_id, a.customer_id, a.account_number, IF(x.status = 'posted' OR v.txn_date > x.txn_date, 1, 0) AS sign, v.reference AS undone_by, v.reversal_reason AS reason, v.txn_date AS undone_on, v.posted_at AS undone_at, x.txn_date AS taken_on
            FROM savings_transactions x JOIN savings_accounts a ON a.tenant_id = x.tenant_id AND a.id = x.savings_account_id LEFT JOIN savings_transactions v ON v.tenant_id = x.tenant_id AND v.reversal_of_id = x.id
            WHERE x.tenant_id = ? AND x.txn_date = ? AND x.txn_type = 'deposit' AND x.teller_session_id IS NOT NULL AND x.status IN ('posted','reversed') AND x.reversal_of_id IS NULL AND $w1
        UNION ALL SELECT 'gf', v.id, v.reference, COALESCE(x.transfer_group, x.reference), v.posted_at, x.amount, 'cash', 'taken_back', x.created_by, a.customer_id, a.account_number, -1, x.reference, v.reversal_reason, v.txn_date, v.posted_at, x.txn_date
            FROM savings_transactions v JOIN savings_transactions x ON x.tenant_id = v.tenant_id AND x.id = v.reversal_of_id AND x.txn_date < v.txn_date JOIN savings_accounts a ON a.tenant_id = x.tenant_id AND a.id = x.savings_account_id
            WHERE v.tenant_id = ? AND v.status = 'posted' AND v.txn_date = ? AND x.txn_type = 'deposit' AND x.teller_session_id IS NOT NULL AND $w1
        UNION ALL SELECT 'fee', f.id, f.reference, f.reference, f.posted_at, f.amount, f.method, f.status, f.created_by, f.customer_id, k.loan_account_number, IF(f.status = 'posted' OR v.txn_date > f.txn_date, 1, 0), v.reference, v.reversal_reason, v.txn_date, v.posted_at, f.txn_date
            FROM loan_fee_payments f JOIN customers k ON k.tenant_id = f.tenant_id AND k.id = f.customer_id LEFT JOIN loan_fee_payments v ON v.tenant_id = f.tenant_id AND v.reversal_of_id = f.id
            WHERE f.tenant_id = ? AND f.txn_date = ? AND f.teller_session_id IS NOT NULL AND f.status IN ('posted','reversed') AND f.reversal_of_id IS NULL AND $w3
        UNION ALL SELECT 'fee', v.id, v.reference, f.reference, v.posted_at, f.amount, f.method, 'taken_back', f.created_by, f.customer_id, k.loan_account_number, -1, f.reference, v.reversal_reason, v.txn_date, v.posted_at, f.txn_date
            FROM loan_fee_payments v JOIN loan_fee_payments f ON f.tenant_id = v.tenant_id AND f.id = v.reversal_of_id AND f.txn_date < v.txn_date JOIN customers k ON k.tenant_id = f.tenant_id AND k.id = f.customer_id
            WHERE v.tenant_id = ? AND v.status = 'posted' AND v.txn_date = ? AND v.method <> 'transfer' AND f.teller_session_id IS NOT NULL AND $w3
        UNION ALL SELECT 'loan', r.id, r.reference, r.reference, r.posted_at, r.amount, r.method, r.status, r.created_by, l.customer_id, COALESCE(k.loan_account_number, l.loan_number), IF(r.status = 'posted' OR v.txn_date > r.txn_date, 1, 0), v.reference, v.reversal_reason, v.txn_date, v.posted_at, r.txn_date
            FROM loan_repayments r JOIN loans l ON l.tenant_id = r.tenant_id AND l.id = r.loan_id JOIN customers k ON k.tenant_id = l.tenant_id AND k.id = l.customer_id LEFT JOIN loan_repayments v ON v.tenant_id = r.tenant_id AND v.reversal_of_id = r.id
            WHERE r.tenant_id = ? AND r.txn_date = ? AND (r.teller_session_id IS NOT NULL OR r.method IN ('bank','gf')) AND r.status IN ('posted','reversed') AND r.reversal_of_id IS NULL AND $w2
        UNION ALL SELECT 'loan', v.id, v.reference, r.reference, v.posted_at, r.amount, r.method, 'taken_back', r.created_by, l.customer_id, COALESCE(k.loan_account_number, l.loan_number), -1, r.reference, v.reversal_reason, v.txn_date, v.posted_at, r.txn_date
            FROM loan_repayments v JOIN loan_repayments r ON r.tenant_id = v.tenant_id AND r.id = v.reversal_of_id AND r.txn_date < v.txn_date JOIN loans l ON l.tenant_id = r.tenant_id AND l.id = r.loan_id JOIN customers k ON k.tenant_id = l.tenant_id AND k.id = l.customer_id
            WHERE v.tenant_id = ? AND v.status = 'posted' AND v.txn_date = ? AND v.method <> 'transfer' AND (r.teller_session_id IS NOT NULL OR r.method IN ('bank','gf')) AND $w2";
    return [$sql, [$t, $date, ...$p1, $t, $date, ...$p1, $t, $date, ...$p3, $t, $date, ...$p3, $t, $date, ...$p2, $t, $date, ...$p2]];
}
/** The entries themselves, newest first, for one officer or for everybody. */
function call_over_list(int $t, string $scope, string $date, ?int $cashier = null, int $limit = 0): array
{
    [$sql, $p] = call_over_rows($t, $scope, $date); return q("SELECT d.*, c.display_name, u.full_name AS cashier FROM ($sql) d JOIN customers c ON c.tenant_id = ? AND c.id = d.customer_id LEFT JOIN users u ON u.tenant_id = ? AND u.id = d.by_id" . ($cashier !== null ? ' WHERE d.by_id = ?' : '') . ' ORDER BY d.posted_at DESC, d.type, d.id DESC' . ($limit > 0 ? " LIMIT $limit" : ''), [...$p, $t, $t, ...($cashier !== null ? [$cashier] : [])])->fetchAll();
}
const NO_ENTRIES = ['n' => 0, 'gf' => '0', 'loan' => '0', 'fee' => '0', 'total' => '0', 'cash' => '0', 'undone' => 0, 'got' => ['amount' => '0', 'gf' => '0', 'loan' => '0', 'fee' => '0', 'short' => '0']];
/** Totals by officer: how many entries count, guaranteed fund, loan repayments, fees, all together, how much of it was cash, and the cash that was handed in and confirmed. */
function call_over_sums(int $t, string $scope, string $date): array
{
    [$sql, $p] = call_over_rows($t, $scope, $date); $out = [];
    foreach (q("SELECT d.by_id, SUM(d.sign = 1) AS n, SUM(d.sign = 0) AS undone, SUM(IF(d.type = 'gf', d.sign * d.amount, 0)) AS gf, SUM(IF(d.type = 'loan', d.sign * d.amount, 0)) AS loan, SUM(IF(d.type = 'fee', d.sign * d.amount, 0)) AS fee, SUM(d.sign * d.amount) AS total, SUM(IF(d.method = 'cash', d.sign * d.amount, 0)) AS cash FROM ($sql) d GROUP BY d.by_id", $p) as $r) { $out[(int) $r['by_id']] = ['n' => (int) $r['n'], 'undone' => (int) $r['undone']] + $r + NO_ENTRIES; }
    foreach (q("SELECT user_id, SUM(amount) AS amount, SUM(COALESCE(gf_amount, 0)) AS gf, SUM(COALESCE(loan_amount, amount)) AS loan, SUM(fee_amount) AS fee, SUM(shortage) AS short FROM cashier_bankings WHERE tenant_id = ? AND business_date = ? AND status = 'received' GROUP BY user_id", [$t, $date]) as $b) { $out[(int) $b['user_id']] = ['got' => $b] + ($out[(int) $b['user_id']] ?? NO_ENTRIES); }
    return $out;
}
/** The cash still to be handed in: [guaranteed fund, loan repayments, fees]. More taken back than entered in one of them is taken off the others. */
function call_over_due(array $s): array
{
    $v = [bcsub((string) $s['gf'], (string) $s['got']['gf'], 4), bcsub(bcsub(bcsub((string) $s['cash'], (string) $s['gf'], 4), (string) $s['fee'], 4), (string) $s['got']['loan'], 4), bcsub((string) $s['fee'], (string) $s['got']['fee'], 4)];
    foreach ($v as $i => $n) { if (bccomp($n, '0', 4) >= 0) { continue; } foreach ($v as $k => $x) { if ($k !== $i && bccomp($n, '0', 4) < 0 && bccomp($x, '0', 4) > 0) { $n = bcadd($x, $n, 4); $v[$k] = bccomp($n, '0', 4) > 0 ? $n : '0'; if (bccomp($n, '0', 4) > 0) { $n = '0'; } } } $v[$i] = $n; } return $v;
}
function due_sum(array $s): string { return array_reduce(call_over_due($s), static fn($a, $b) => bcadd($a, $b, 4), '0'); }
/** The cash that was really received from an officer: what was confirmed, less what was missing and accepted. */
function cash_got(array $s): string { return bcsub((string) $s['got']['amount'], (string) $s['got']['short'], 4); }
/** Where the figures of an officer stand: [colour, words, state]. The state is none, open (the accountant can confirm) or confirmed. */
function call_over_match(array $s, string $currency): array
{
    $left = due_sum($s); $c = bccomp($left, '0', 4); $some = bccomp((string) $s['got']['amount'], '0', 4) > 0;
    if ($c > 0) { return ['warn', $some ? money($left, $currency) . ' more was entered after the confirmation' : 'Not confirmed yet', 'open']; } if (!$some) { return ['', $s['n'] > 0 ? 'No cash to hand in' : 'No entries', 'none']; }
    $short = (string) $s['got']['short']; $lost = bccomp($short, '0', 4) > 0;
    return [$lost ? 'warn' : 'good', 'Confirmed' . ($lost ? ', ' . money($short, $currency) . ' short' : '') . ($c < 0 ? ', and ' . money(ltrim($left, '-'), $currency) . ' was reversed after that' : ''), 'confirmed'];
}
/** Every officer that this person may see: whoever has a till or takes loan applications, and anybody else with entries on the day. */
function call_over_people(int $t, string $scope, array $sums): array
{
    $me = $GLOBALS['kudixAccount']; $all = $scope === 'tenant'; $see = $all ? [] : my_branches(); $people = [];
    $ids = array_values(array_unique([(int) $me['id'], ...array_keys($sums), ...array_keys(officers($t)), ...array_map('intval', q("SELECT user_id FROM tellers WHERE tenant_id = ? AND status = 'active'", [$t])->fetchAll(PDO::FETCH_COLUMN))])); $in = implode(',', array_fill(0, count($ids), '?'));
    foreach (q("SELECT u.id, u.full_name, u.status, (SELECT GROUP_CONCAT(a.name ORDER BY a.name SEPARATOR ', ') FROM areas a WHERE a.tenant_id = u.tenant_id AND a.cashier_user_id = u.id AND a.is_active = 1) AS areas, (SELECT GROUP_CONCAT(b.branch_id) FROM user_branches b WHERE b.tenant_id = u.tenant_id AND b.user_id = u.id) AS branches, l.id AS teller, l.branch_id AS till_branch, l.cash_account_id, k.name AS till FROM users u LEFT JOIN tellers l ON l.tenant_id = u.tenant_id AND l.user_id = u.id AND l.status = 'active' LEFT JOIN cash_accounts k ON k.tenant_id = l.tenant_id AND k.id = l.cash_account_id WHERE u.tenant_id = ? AND u.id IN ($in) ORDER BY u.full_name", [$t, ...$ids]) as $u) {
        $u['id'] = (int) $u['id']; $busy = isset($sums[$u['id']]); $near = $all || array_intersect($see, array_map('intval', explode(',', (string) $u['branches']))) !== []; if ($u['id'] !== (int) $me['id'] && (!$near || (!$busy && $u['status'] === 'disabled'))) { continue; } if ($u['id'] === (int) $me['id'] && !$busy && $u['teller'] === null) { continue; } $people[$u['id']] = $u;
    }
    uasort($people, static fn($a, $b) => [$a['id'] !== (int) $me['id'], $a['full_name']] <=> [$b['id'] !== (int) $me['id'], $b['full_name']]); return $people;
}
/** What the till can still hand over of an amount. Cash that was paid out of it, for a loan for example, is no longer there. */
function till_gives(int $t, int $cash, string $sum): string { $has = (string) q('SELECT balance FROM cash_accounts WHERE tenant_id = ? AND id = ?', [$t, $cash])->fetchColumn(); return bcadd(bccomp($has, $sum, 4) < 0 ? $has : $sum, '0', 4); }
/** The button with which the accountant confirms that the cash of an officer was received, or nothing. The General Manager has a second one, for cash that is missing. */
function confirm_figures_button(array $u, array $s, string $currency, bool $today): string
{
    $me = $GLOBALS['kudixAccount']; if (!$today || $me['tenant_status'] === 'read_only' || (int) $u['id'] === (int) $me['id'] || call_over_match($s, $currency)[2] !== 'open' || !receives_cash((int) $u['till_branch'])) { return ''; } [$gf, $loan, $fee] = call_over_due($s); $sum = due_sum($s); $give = till_gives((int) $me['tenant_id'], (int) $u['cash_account_id'], $sum); $out = bcsub($sum, $give, 4);
    $ask = post_form('confirm', '<input type="hidden" name="row" value="' . (int) $u['id'] . '"><input type="hidden" name="amount" value="' . e($sum . '/' . $give) . '">', 'Confirm cash', 'Did you count ' . money($give, $currency) . ' in cash from ' . $u['full_name'] . '? Guaranteed fund ' . money($gf) . ', loan repayments ' . money($loan) . (bccomp($fee, '0', 4) > 0 ? ', processing and application fees ' . money($fee) : '') . '.' . (bccomp($out, '0', 4) > 0 ? ' ' . money($out, $currency) . ' of it was already paid out of the till.' : '') . ' It then goes into the vault.', 'btn-sm btn-primary');
    return can('cash.approve') && bccomp($give, '0', 4) > 0 ? '<div class="k-actions k-pairs">' . $ask . '<button type="button" class="btn btn-sm btn-outline-danger" data-short="' . (int) $u['id'] . '" data-seen="' . e($sum . '/' . $give) . '" data-name="' . e($u['full_name']) . '" data-say="' . e($u['full_name'] . ' should hand in ' . money($give, $currency) . '.') . '">Cash is short</button></div>' : $ask;
}
/** Where the General Manager accepts that cash of an officer is missing: what was counted, and why. $back is where to return: 'day' for the day close, or the number of the officer whose report is open. */
function shortage_box(string $currency, string $back = ''): void
{
    if (!can('cash.approve') || $GLOBALS['kudixAccount']['tenant_status'] === 'read_only') { return; }
    echo '<dialog class="k-ask-box" id="short" aria-labelledby="shortTitle"><h2 id="shortTitle">Accept missing cash</h2><p id="shortSay"></p><form method="post" action="call_over.php' . (ctype_digit($back) ? '?cashier=' . $back : '') . '">' . csrf_field() . '<input type="hidden" name="do" value="shortage"><input type="hidden" name="row"><input type="hidden" name="amount"><input type="hidden" name="back" value="' . e($back) . '">'
        . field('counted', "Cash you counted, in $currency", '', 'text', ['required' => true, 'inputmode' => 'decimal', 'maxlength' => 20, 'autocomplete' => 'off']) . field('reason', 'Why is it short?', '', 'textarea', ['required' => true, 'rows' => 2, 'minlength' => 5, 'maxlength' => 300]) . '<p class="form-text">The cash you counted goes into the vault. The missing part is written down as a shortage of this officer, with your name and reason, and the day can close.</p><div class="d-flex justify-content-end gap-2"><button type="button" class="btn btn-outline-secondary" data-shut>Cancel</button><button class="btn btn-danger">Accept the shortage</button></div></form></dialog>'
        . '<script nonce="' . KUDIX_NONCE . '">(() => { const box = document.getElementById(\'short\'), f = box.querySelector(\'form\'); document.addEventListener(\'click\', ev => { const b = ev.target.closest(\'[data-short]\'); if (!b) return; f.reset(); f.elements.row.value = b.dataset.short; f.elements.amount.value = b.dataset.seen; document.getElementById(\'shortSay\').textContent = b.dataset.say; box.showModal(); }); box.addEventListener(\'click\', ev => { if (ev.target === box || ev.target.closest(\'[data-shut]\')) box.close(); }); })();</script>';
}
/** The figures of every officer side by side, those with entries first. */
function figures_table(array $people, array $sums, string $date, string $currency, bool $today): void
{
    $all = array_fill(0, 5, '0'); $fees = gf_only() || array_filter($sums, static fn($s) => bccomp((string) $s['fee'], '0', 4) !== 0) !== []; $num = static fn(string $v, bool $strong = false, string $tone = ''): string => '<td class="k-num' . $tone . '">' . ($strong ? '<strong>' : '') . (bccomp($v, '0', 4) < 0 ? '-' : '') . e(money(ltrim($v, '-'))) . ($strong ? '</strong>' : '') . '</td>'; $rows = $idle = '';
    foreach ($people as $id => $u) {
        $s = $sums[$id] ?? NO_ENTRIES; $m = call_over_match($s, $currency); $v = [(string) $s['gf'], (string) $s['loan'], (string) $s['total'], cash_got($s), (string) $s['fee']]; foreach ($v as $i => $n) { $all[$i] = bcadd($all[$i], $n, 4); } $link = '<a class="k-pickname" href="call_over.php?cashier=' . $id . '">' . e($u['full_name']) . ($id === (int) $GLOBALS['kudixAccount']['id'] ? ' (you)' : '') . '</a>';
        $line = '<tr' . (isset($sums[$id]) ? '' : ' class="is-idle"') . '><td>' . $link . '<br><small class="k-areas">' . e($u['areas'] ?? $u['till'] ?? 'No area') . '</small></td>' . $num($v[0]) . $num($v[1], false, ' k-bad') . ($fees ? $num($v[4]) : '') . $num($v[2], true) . '<td class="k-wrap-cell">' . ($m[0] === '' ? '<span class="k-held">' : '<span class="k-status is-' . $m[0] . '">') . e($m[1]) . '</span>' . (bccomp((string) $s['total'], (string) $s['cash'], 4) !== 0 ? '<br><small>' . e(money(bcsub((string) $s['total'], (string) $s['cash'], 4))) . (gf_only() ? ' came from the guaranteed fund, not in cash' : ' was not paid in cash') . '</small>' : '') . '</td><td class="k-noprint">' . confirm_figures_button($u, $s, $currency, $today) . '</td></tr>'; if (isset($sums[$id])) { $rows .= $line; } else { $idle .= $line; }
    }
    echo '<div class="table-responsive"><table class="table k-stripes"><thead><tr><th>Officer</th><th class="k-num">' . (gf_only() ? 'Guaranteed fund' : 'Deposits') . ' (' . e($currency) . ')</th><th class="k-num">Loan repayments (' . e($currency) . ')</th>' . ($fees ? '<th class="k-num">Fees (' . e($currency) . ')</th>' : '') . '<th class="k-num">Total (' . e($currency) . ')</th><th>Cash</th><th class="k-noprint"></th></tr></thead><tbody>' . $rows . $idle . '</tbody><tfoot><tr><th>All officers</th>' . str_replace(['<td', '</td>'], ['<th', '</th>'], $num($all[0]) . $num($all[1], false, ' k-bad') . ($fees ? $num($all[4]) : '') . $num($all[2])) . '<th>' . e(money($all[3])) . ' confirmed</th><th class="k-noprint"></th></tr></tfoot></table></div>';
}
/** The officers whose cash of a day is not confirmed: [name, what is missing]. */
function figures_open(int $t, string $date, string $currency, ?int $user = null): array
{
    $r = []; foreach (call_over_sums($t, 'tenant', $date) as $id => $s) { if (($user === null || $user === $id) && call_over_match($s, $currency)[2] === 'open') { $r[] = [(string) q('SELECT full_name FROM users WHERE tenant_id = ? AND id = ?', [$t, $id])->fetchColumn(), money(due_sum($s), $currency) . ' in cash is not confirmed yet']; } } return $r;
}
/** Whether this person receives the cash of officers in a branch: whoever moves cash, or approves it. */
function receives_cash(int $branch): bool
{
    foreach (['cash.transfer', 'cash.approve'] as $k) { $s = $GLOBALS['kudixAccount']['permissions'][$k] ?? ''; if ($s === 'tenant' || ($s === 'branch' && in_array($branch, my_branches(), true))) { return true; } } return false;
}
/** The accountant counted the cash of an officer. It must be what the officer entered. The cash leaves the till and goes into the vault of the branch. $seen holds what stood on the screen of the accountant: the entries and the cash, with a stroke between them.
 * When cash is missing, the General Manager gives what was counted and why. The missing part leaves the till as a shortage, which waits under Shortages and overages until somebody bears it. */
function confirm_figures(int $t, array $day, int $user, string $seen, ?string $counted = null, string $why = ''): string
{
    $me = $GLOBALS['kudixAccount']; $date = $day['business_date']; $cur = $day['currency']; $l = one("SELECT * FROM tellers WHERE tenant_id = ? AND user_id = ?", [$t, $user]); need($l !== null, 'This person has no till.'); need(receives_cash((int) $l['branch_id']), 'You do not receive cash in that branch.');
    $v = one("SELECT id FROM cash_accounts WHERE tenant_id = ? AND branch_id = ? AND cash_type = 'vault' AND is_active = 1 ORDER BY id LIMIT 1", [$t, $l['branch_id']]); need($v !== null, 'This branch has no vault to put the cash in. Add one under Tills and vaults.'); $ids = [(int) $l['cash_account_id'], (int) $v['id']]; sort($ids); $c = []; foreach ($ids as $i) { $c[$i] = lock_cash($t, $i); } $till = $c[(int) $l['cash_account_id']]; $vault = $c[(int) $v['id']];
    $s = call_over_sums($t, 'tenant', $date)[$user] ?? NO_ENTRIES; need(call_over_match($s, $cur)[2] === 'open', 'There is no cash to confirm for this officer.'); [$gf, $loan, $fee] = call_over_due($s); $sum = due_sum($s); $give = till_gives($t, (int) $till['id'], $sum); need($seen === "$sum/$give", 'The entries changed while you were looking. The cash is now ' . money($give, $cur) . '. Check again.');
    $short = '0'; if ($counted !== null) {
        $s = $me['permissions']['cash.approve'] ?? ''; need($s === 'tenant' || ($s === 'branch' && in_array((int) $l['branch_id'], my_branches(), true)), 'Only the General Manager accepts missing cash.'); need($user !== (int) $me['id'], 'Someone else must decide about your own cash.'); need(mb_strlen($why) >= 5, 'Write why the cash is short.');
        $n = parse_money($counted, (int) $day['currency_decimals']); need($n !== null, 'Enter the cash you counted as an amount, for example 50 or 0.'); need(bccomp($n, $give, 4) < 0, 'That is not short. The officer should hand in ' . money($give, $cur) . '. Press Confirm cash instead.'); $short = bcsub($give, $n, 4); $give = bcadd($n, '0', 4);
    }
    $own = second_person($day, $user, $sum, 'Someone else must confirm your cash.'); $ref = tenant_number($t, 'cash_banking', 'HI-'); $j = null; $paid = bcsub(bcsub($sum, $give, 4), $short, 4); $lost = bccomp($short, '0', 4) > 0; $got = bccomp($give, '0', 4) > 0; $note = bccomp($paid, '0', 4) === 0 ? null : money($paid, $cur) . ' of it was already paid out of the till';
    if ($got || $lost) {
        $x = till_session($t, (int) $till['id']); need($x !== null || (gf_only() && !$lost && one("SELECT id FROM teller_sessions WHERE tenant_id = ? AND teller_id = ? AND status = 'pending_close'", [$t, $l['id']]) === null), $till['name'] . ' is not open. ' . (gf_only() ? 'Open it under Tills.' : 'Ask the officer to open it.'));
        $j = post_journal($t, ['branch' => (int) $till['branch_id'], 'date' => $date, 'currency' => $cur, 'source' => 'cash', 'reference' => $ref, 'description' => $till['name'] . ' to ' . $vault['name'] . ($lost ? ', ' . money($short, $cur) . ' short' : ''), 'maker' => $user] + ($lost ? ['approver' => (int) $me['id']] : []), [...($got ? [[(int) $vault['branch_id'], (int) $vault['gl_account_id'], $give, null, 'cash_account', (int) $vault['id']]] : []), ...($lost ? [[(int) $till['branch_id'], gl_account($t, 'cash.shortage', $date, (int) $till['branch_id']), $short, null, 'teller_session', (int) $x['id'], mb_substr($why, 0, 255)]] : []), [(int) $till['branch_id'], (int) $till['gl_account_id'], '-' . bcadd($give, $short, 4), null, 'cash_account', (int) $till['id']]]);
        $o = ['journal' => $j, 'date' => $date, 'type' => 'transfer', 'source' => 'cashier_banking', 'reference' => $ref, 'maker' => $user, 'approver' => (int) $me['id']]; if ($got) { move_cash($t, $till, $x, 'out', $give, $o); move_cash($t, $vault, null, 'in', $give, $o); }
        // The missing cash leaves the till now, so it counts among the movements of the session. The till then closes on what is really in it.
        if ($lost) { move_cash($t, $till, $x, 'out', $short, ['type' => 'shortage', 'notes' => $why] + $o); q('UPDATE teller_sessions SET total_out = total_out + ? WHERE tenant_id = ? AND id = ?', [$short, $t, $x['id']]); }
    }
    q("INSERT INTO cashier_bankings (tenant_id, branch_id, user_id, business_date, currency, amount, gf_amount, loan_amount, fee_amount, shortage, decision_note, note, reference, cash_account_id, status, journal_entry_id, decided_by, decided_at, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'received', ?,?, UTC_TIMESTAMP(), ?)", [$t, $till['branch_id'], $user, $date, $cur, $sum, $gf, $loan, $fee, $short, $lost ? $why : null, $note, $ref, $till['id'], $j, $me['id'], $me['id']]);
    audit($lost ? 'cash.shortage_accepted' : 'cash.figures_confirmed', 'success', ($lost ? ['reason' => $why] : []) + ['branch_id' => $till['branch_id'], 'target_type' => 'cashier_banking', 'target_id' => $GLOBALS['db']->lastInsertId(), 'after' => ['reference' => $ref, 'cashier' => $user, 'amount' => $sum, 'gf' => $gf, 'loan' => $loan, 'fee' => $fee, 'cash_moved' => $give, 'short' => $short, 'journal' => $j, 'own_entry' => $own]]);
    if ($lost) { book_case($t, $day, $till, 'shortage', $short, (int) $x['id'], $j, $why); }
    notify_user($t, $user, 'Your cash was confirmed', $me['full_name'] . ' received ' . money($give, $cur) . ' in cash from you, for entries of ' . money($sum, $cur) . '.' . ($lost ? ' ' . money($short, $cur) . ' was missing: ' . $why : ''), "call_over.php?cashier=$user");
    if ($lost) { notify_holders($t, ['cash.transfer'], (int) $till['branch_id'], 'Missing cash was accepted', $me['full_name'] . ' accepted that ' . money($short, $cur) . ' of the cash of ' . q('SELECT full_name FROM users WHERE tenant_id = ? AND id = ?', [$t, $user])->fetchColumn() . ' is missing: ' . $why, 'cash_differences.php', (int) $me['id']); } return $give;
}
// KUDIX:BLOCK CALLOVER END

$me = require_login(); $scope = require_permission('periods.view'); $t = (int) $me['tenant_id'];

/** What must be finished before the day can close: the sentence, what it is, its row and the details needed to finish it here. */
function day_blockers(int $t): array
{
    $r = [];
    // With the three roles, the cash of every officer is confirmed before anything else. A till that holds nothing then closes with the day; a till that still holds cash is counted and closed here first.
    $day = one('SELECT business_date, currency FROM tenant_settings WHERE tenant_id = ?', [$t]); if (gf_only()) { foreach (figures_open($t, $day['business_date'], $day['currency']) as [$name, $what]) { $r[] = ["$name: $what.", 'figures', 0, []]; } }
    foreach (q("SELECT s.id, s.branch_id, s.status, s.closed_by, l.user_id, c.name, c.balance, b.name AS branch FROM teller_sessions s JOIN tellers l ON l.tenant_id = s.tenant_id AND l.id = s.teller_id JOIN cash_accounts c ON c.tenant_id = l.tenant_id AND c.id = l.cash_account_id JOIN branches b ON b.tenant_id = s.tenant_id AND b.id = s.branch_id WHERE s.tenant_id = ? AND s.status <> 'closed' ORDER BY b.name, c.name", [$t]) as $s) { if (gf_only() && $s['status'] === 'open' && bccomp($s['balance'], '0', 4) === 0) { continue; } $r[] = [$s['name'] . ' (' . $s['branch'] . ') ' . ($s['status'] === 'open' ? (gf_only() ? 'still holds ' . money($s['balance'], $day['currency']) . '. Count it and close the till.' : 'is still open.') : 'is waiting for a supervisor to review its count.'), $s['status'] === 'open' ? 'till' : 'review', (int) $s['id'], $s]; }
    foreach (q("SELECT x.id, x.reference, x.amount, x.currency, b.name AS branch FROM cash_transfers x JOIN branches b ON b.tenant_id = x.tenant_id AND b.id = x.branch_id WHERE x.tenant_id = ? AND ((x.status IN ('approved','dispatched') AND x.transfer_type IN ('vault_to_till','till_to_vault','till_to_till')) OR (x.status = 'dispatched' AND x.transfer_type = 'vault_to_vault')) ORDER BY x.id", [$t]) as $x) { $r[] = ['Cash transfer ' . $x['reference'] . ' of ' . money($x['amount'], $x['currency']) . ' (' . $x['branch'] . ') has not been received or cancelled.', 'transfer', (int) $x['id'], $x]; }
    foreach (q("SELECT x.id, x.reference, x.amount, x.currency, x.status, u.full_name, b.name AS branch FROM collector_remittances x JOIN users u ON u.tenant_id = x.tenant_id AND u.id = x.collector_user_id JOIN branches b ON b.tenant_id = x.tenant_id AND b.id = x.branch_id WHERE x.tenant_id = ? AND x.status IN ('initiated','pending_approval','approved') ORDER BY x.id", [$t]) as $x) { $r[] = ['Collector cash ' . $x['reference'] . ' of ' . money($x['amount'], $x['currency']) . ' from ' . $x['full_name'] . ' (' . $x['branch'] . ') ' . ($x['status'] === 'pending_approval' ? 'has a difference to review.' : 'has not been received or cancelled.'), 'handover', (int) $x['id'], $x]; }
    if (policy($t, 'cash.vault_count', $day['business_date']) === '1') { foreach (q("SELECT c.id, c.name, b.name AS branch FROM cash_accounts c JOIN branches b ON b.tenant_id = c.tenant_id AND b.id = c.branch_id WHERE c.tenant_id = ? AND c.cash_type = 'vault' AND c.is_active = 1 AND c.balance <> 0 AND NOT EXISTS (SELECT 1 FROM cash_counts n WHERE n.tenant_id = c.tenant_id AND n.cash_account_id = c.id AND n.business_date = ?) ORDER BY b.name, c.name", [$t, $day['business_date']]) as $x) { $r[] = [$x['name'] . ' (' . $x['branch'] . ') has not been counted today.', 'count', (int) $x['id'], $x]; } }
    return $r;
}
/**
 * One day's interest. An account that earns daily gets its closing balance x rate / 100 / days in the year, kept to ten decimals.
 * An account that earns on its lowest balance gets it once, on the last day of the month: the lowest closing balance of the month
 * x rate / 100 / days in the year x the days the account was open that month.
 * The ledger is then brought to the rounded total for each branch, so rounding never builds up.
 */
function accrue_interest(int $t, array $day, string $date): int
{
    $dec = (int) $day['currency_decimals']; $join = 'JOIN savings_products p ON p.tenant_id = a.tenant_id AND p.id = a.savings_product_id WHERE'; $open = "IN ('active','dormant','frozen')";
    // Each source: [balance used, amount earned, SQL, values].
    $sources = [['a.ledger_balance', 'ROUND(a.ledger_balance * p.interest_rate / 100 / p.day_count, 10)', "FROM savings_accounts a $join a.tenant_id = ? AND a.status $open AND a.ledger_balance > 0 AND p.interest_method = 'daily_balance' AND p.interest_rate > 0", [$t]]];
    if ($date === (new DateTimeImmutable($date))->format('Y-m-t')) {
        $first = substr($date, 0, 8) . '01'; $x = 'FROM savings_transactions x WHERE x.tenant_id = s.tenant_id AND x.savings_account_id = s.id AND x.txn_date';
        $start = "(SELECT x.balance_after $x < ? ORDER BY x.id DESC LIMIT 1)"; $least = "(SELECT MIN(x.balance_after) $x BETWEEN ? AND ? AND x.id = (SELECT MAX(y.id) FROM savings_transactions y WHERE y.tenant_id = x.tenant_id AND y.savings_account_id = x.savings_account_id AND y.txn_date = x.txn_date))";
        $sources[] = ['a.used', 'ROUND(a.used * p.interest_rate / 100 / p.day_count * a.days, 10)', "FROM (SELECT s.id, s.tenant_id, s.branch_id, s.savings_product_id, CASE WHEN s.opened_on < ? THEN LEAST(COALESCE($start, 0), COALESCE($least, $start, 0)) ELSE COALESCE($least, 0) END AS used, DATEDIFF(?, GREATEST(COALESCE(s.opened_on, ?), ?)) + 1 AS days FROM savings_accounts s JOIN savings_products r ON r.tenant_id = s.tenant_id AND r.id = s.savings_product_id AND r.interest_method = 'minimum_balance' WHERE s.tenant_id = ? AND s.status $open) a $join a.used > 0 AND p.interest_rate > 0", [$first, $first, $first, $date, $first, $first, $date, $date, $first, $first, $t]];
    }
    $groups = interest_groups($t, $date); $share = [];
    foreach ($sources as [, $amount, $who, $p]) { foreach (q("SELECT a.branch_id, a.savings_product_id, SUM($amount) AS earned $who GROUP BY a.branch_id, a.savings_product_id ORDER BY a.branch_id, a.savings_product_id", $p)->fetchAll() as $x) { $b = (int) $x['branch_id']; $p = (int) $x['savings_product_id']; $k = $b . ':' . gl_account($t, 'savings.interest_payable', $date, $b, $p); $groups[$k]['owed'] = bcadd($groups[$k]['owed'] ?? '0', $x['earned'], 10); $e = gl_account($t, 'savings.interest_expense', $date, $b, $p); $share[$k][$e] = bcadd($share[$k][$e] ?? '0', $x['earned'], 10); } }
    foreach (q("SELECT l.branch_id, l.gl_account_id, SUM(l.credit - l.debit) AS held FROM journal_lines l JOIN journal_entries j ON j.tenant_id = l.tenant_id AND j.id = l.journal_entry_id AND j.status = 'posted' WHERE l.tenant_id = ? AND l.subledger_type = 'savings_interest' GROUP BY l.branch_id, l.gl_account_id", [$t]) as $x) { $groups[$x['branch_id'] . ':' . $x['gl_account_id']]['held'] = $x['held']; }
    $lines = [];
    foreach ($groups as $k => $g) {
        [$b, $gl] = array_map('intval', explode(':', $k)); $gap = bcsub(money_round($g['owed'] ?? '0', $dec), $g['held'] ?? '0', 4); if (bccomp($gap, '0', 4) === 0) { continue; }
        $lines[] = [$b, $gl, bcmul($gap, '-1', 4), null, 'savings_interest', null]; $parts = $share[$k] ?? [gl_account($t, 'savings.interest_expense', $date, $b) => '0']; $left = $gap; $end = array_key_last($parts); $all = '0'; foreach ($parts as $v) { $all = bcadd($all, $v, 10); }
        foreach ($parts as $e => $v) { $n = $e === $end ? $left : money_round(bcdiv(bcmul($gap, $v, 16), $all, 12), $dec); $left = bcsub($left, $n, 4); $lines[] = [$b, (int) $e, $n, null, null, null]; }
    }
    $journal = $lines === [] ? null : post_journal($t, ['branch' => (int) q('SELECT id FROM branches WHERE tenant_id = ? ORDER BY is_head_office DESC, id LIMIT 1', [$t])->fetchColumn(), 'date' => $date, 'currency' => $day['currency'], 'source' => 'savings_interest', 'reference' => 'ACC-' . str_replace('-', '', $date), 'description' => 'Savings interest earned on ' . $date], $lines);
    $n = 0; foreach ($sources as [$used, $amount, $who, $p]) { $n += q("INSERT INTO savings_interest_accruals (tenant_id, savings_account_id, accrual_date, balance_used, annual_rate, amount, journal_entry_id) SELECT a.tenant_id, a.id, ?, $used, p.interest_rate, $amount, ? $who", [$date, $journal, ...$p])->rowCount(); }
    q('UPDATE savings_accounts a JOIN savings_interest_accruals i ON i.tenant_id = a.tenant_id AND i.savings_account_id = a.id AND i.accrual_date = ? SET a.accrued_interest = a.accrued_interest + i.amount WHERE a.tenant_id = ?', [$date, $t]);
    return $n;
}
/** Pays earned interest on accounts whose product pays out on this month end. */
function pay_interest(int $t, array $day, string $date): int
{
    $m = (int) substr($date, 5, 2); $due = ["'monthly'", "'none'"]; if ($m % 3 === 0) { $due[] = "'quarterly'"; } if ($m % 6 === 0) { $due[] = "'semiannual'"; } if ($m === 12) { $due[] = "'annual'"; } $dec = (int) $day['currency_decimals']; $n = 0;
    foreach (q("SELECT a.id FROM savings_accounts a JOIN savings_products p ON p.tenant_id = a.tenant_id AND p.id = a.savings_product_id WHERE a.tenant_id = ? AND a.status IN ('active','dormant') AND a.accrued_interest > 0 AND p.interest_frequency IN (" . implode(',', $due) . ') ORDER BY a.id', [$t])->fetchAll(PDO::FETCH_COLUMN) as $id) {
        $id = (int) $id; $a = lock_accounts($t, [$id]); $pay = money_round($a[$id]['accrued_interest'], $dec); if (bccomp($pay, '0', 4) <= 0) { continue; }
        $from = q("SELECT MIN(accrual_date) FROM savings_interest_accruals WHERE tenant_id = ? AND savings_account_id = ? AND accrual_date > COALESCE((SELECT MAX(interest_to) FROM savings_transactions WHERE tenant_id = ? AND savings_account_id = ? AND txn_type = 'interest'), '1970-01-01')", [$t, $id, $t, $id])->fetchColumn();
        post_receipt($t, $day, $a, [[$id, 'interest', 'credit', $pay, null]], null, ['prefix' => 'IN', 'branch' => (int) $a[$id]['branch_id'], 'date' => $date, 'channel' => 'system', 'interest_from' => $from ?: null, 'interest_to' => $date, 'notes' => 'Interest to ' . $date]); $n++;
    }
    return $n;
}
/** Takes monthly fees. An account that cannot cover the fee is left alone and counted. */
function take_fees(int $t, array $day, string $date): array
{
    $done = $short = 0; $products = q("SELECT DISTINCT savings_product_id FROM fee_definitions WHERE tenant_id = ? AND event_code = 'monthly' AND is_active = 1 AND savings_product_id IS NOT NULL", [$t])->fetchAll(PDO::FETCH_COLUMN);
    foreach ($products as $p) {
        $fees = fees_due($t, (int) $p, 'monthly', $date, '0', (int) $day['currency_decimals']); if ($fees === []) { continue; } $sum = '0'; foreach ($fees as $f) { $sum = bcadd($sum, $f['amount'], 4); }
        foreach (q("SELECT id FROM savings_accounts WHERE tenant_id = ? AND savings_product_id = ? AND status = 'active' ORDER BY id", [$t, $p])->fetchAll(PDO::FETCH_COLUMN) as $id) {
            $id = (int) $id; $a = lock_accounts($t, [$id]); if (bccomp(available($a[$id]), $sum, 4) < 0) { $short++; continue; }
            post_receipt($t, $day, $a, array_map(static fn($f) => [$id, 'fee', 'debit', $f['amount'], $f], $fees), null, ['prefix' => 'FE', 'branch' => (int) $a[$id]['branch_id'], 'date' => $date, 'channel' => 'system']); $done++;
        }
    }
    return [$done, $short];
}

/** With the three roles nobody closes their own till. Every till that holds nothing is closed here, in the same step as the day, so that all of them start the next day closed. Returns how many. */
function close_empty_tills(int $t, array $day): int
{
    $me = (int) $GLOBALS['kudixAccount']['id']; $n = 0; if (!gf_only()) { return 0; }
    foreach (q("SELECT s.id, l.cash_account_id FROM teller_sessions s JOIN tellers l ON l.tenant_id = s.tenant_id AND l.id = s.teller_id WHERE s.tenant_id = ? AND s.status = 'open' ORDER BY l.cash_account_id", [$t])->fetchAll() as $x) {
        $cash = lock_cash($t, (int) $x['cash_account_id']); $s = till_session($t, (int) $cash['id']); if ($s === null) { continue; } $expected = bcsub(bcadd($s['opening_balance'], $s['total_in'], 4), $s['total_out'], 4);
        need(bccomp($cash['balance'], '0', 4) === 0, $cash['name'] . ' still holds ' . money($cash['balance'], $day['currency']) . '. Count it and close the till first.'); need(bccomp($expected, '0', 4) === 0, 'The records of ' . $cash['name'] . ' do not agree. Contact KUDIX support before closing.');
        q("UPDATE teller_sessions SET expected_closing = 0, counted_closing = 0, difference = 0, status = 'closed', closed_by = ?, closed_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND id = ?", [$me, $t, $s['id']]); $n++;
        audit('till.closed_with_day', 'success', ['branch_id' => $s['branch_id'], 'target_type' => 'teller_session', 'target_id' => (int) $s['id'], 'after' => ['till' => $cash['name'], 'counted' => '0', 'date' => $s['business_date']]]);
    }
    return $n;
}
/** Closes a till its officer left open. The count of the cash decides: a difference waits for someone else to review it. */
function close_left_till(int $t, int $id, string $counted, string $why): string
{
    $me = $GLOBALS['kudixAccount']; $day = business_day($t); $cur = $day['currency'];
    $x = one('SELECT s.branch_id, l.user_id, l.cash_account_id FROM teller_sessions s JOIN tellers l ON l.tenant_id = s.tenant_id AND l.id = s.teller_id WHERE s.tenant_id = ? AND s.id = ?', [$t, $id]); $reach = $me['permissions']['teller_sessions.approve'] ?? '';
    need($x !== null && ($reach === 'tenant' || ($reach === 'branch' && in_array((int) $x['branch_id'], my_branches(), true))), 'You cannot close a till of that branch.'); need((int) $x['user_id'] !== (int) $me['id'], gf_only() ? 'Somebody else counts your own till and closes it.' : 'Close your own till under My till.');
    $cash = lock_cash($t, (int) $x['cash_account_id']); $s = till_session($t, (int) $cash['id']); need($s !== null && (int) $s['id'] === $id, 'This till is no longer open.');
    need(one("SELECT id FROM cash_transfers WHERE tenant_id = ? AND ((? IN (from_cash_account_id, to_cash_account_id) AND status IN ('approved','dispatched')) OR (from_cash_account_id = ? AND status = 'pending_approval')) LIMIT 1", [$t, $cash['id'], $cash['id']]) === null, 'Cash is still on the way to or from this till. Receive or cancel it first.'); if (gf_only()) { $open = figures_open($t, $s['business_date'], $cur, (int) $x['user_id']); need($open === [], 'Confirm the cash of this officer first. ' . ($open[0][1] ?? '') . '.'); }
    $n = parse_money($counted, (int) $day['currency_decimals']); need($n !== null, 'Count the cash in the till and enter the total.'); if (gf_only() && $why === '') { $why = 'Counted at the end of the day'; } need($why !== '', 'Say why the officer did not close the till.');
    $expected = bcsub(bcadd($s['opening_balance'], $s['total_in'], 4), $s['total_out'], 4); need(bccomp($expected, $cash['balance'], 4) === 0, 'The till\'s records do not agree. Contact KUDIX support before closing.'); $diff = bcsub($n, $expected, 4); $same = bccomp($diff, '0', 4) === 0;
    q('UPDATE teller_sessions SET expected_closing = ?, counted_closing = ?, difference = ?, status = ?, closed_by = ?, closed_at = ' . ($same ? 'UTC_TIMESTAMP()' : 'NULL') . ' WHERE tenant_id = ? AND id = ?', [$expected, $n, $diff, $same ? 'closed' : 'pending_close', $me['id'], $t, $id]);
    audit($same ? 'till.closed_for_cashier' : 'till.counted_with_difference', 'success', ['branch_id' => $s['branch_id'], 'target_type' => 'teller_session', 'target_id' => $id, 'reason' => $why, 'after' => ['cashier' => (int) $x['user_id'], 'counted' => $n, 'expected' => $expected, 'difference' => $diff]]);
    notify_user($t, (int) $x['user_id'], gf_only() ? 'Your till was counted and closed' : 'Your till was closed for you', $me['full_name'] . ' counted ' . money($n, $cur) . ' in ' . $cash['name'] . ' and ' . ($same ? 'closed it.' : 'found a difference of ' . money($diff, $cur) . '.') . (gf_only() ? '' : ' Reason: ' . $why), 'till.php');
    return $same ? $cash['name'] . ' is closed. The count matches.' : 'The count differs by ' . money($diff, $cur) . '. Someone else must review it under Tills and vaults.';
}
/** Cancels a collector's handover that nobody received. The cash stays recorded with the collector. */
function cancel_handover(int $t, int $id, string $why): string
{
    $me = $GLOBALS['kudixAccount']; need(($me['permissions']['periods.close'] ?? '') === 'tenant', 'Only someone who may close the day can cancel this here.'); need($why !== '', 'Give a reason.');
    $x = one("SELECT * FROM collector_remittances WHERE tenant_id = ? AND id = ? AND status IN ('initiated','pending_approval','approved') FOR UPDATE", [$t, $id]); need($x !== null, 'This handover is no longer waiting.');
    q("UPDATE collector_remittances SET status = 'cancelled', notes = ? WHERE tenant_id = ? AND id = ?", [mb_substr('Cancelled by ' . $me['full_name'] . ' at day close: ' . $why, 0, 500), $t, $id]);
    audit('remittance.cancelled', 'success', ['branch_id' => $x['branch_id'], 'target_type' => 'collector_remittance', 'target_id' => $id, 'reason' => $why, 'after' => ['reference' => $x['reference'], 'amount' => $x['amount'], 'difference' => $x['difference']]]); return $x['reference'] . ' was cancelled. The cash is still recorded with the collector.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && input('do', 20) === 'confirm') {
    csrf_check(); if (!can('cash.transfer') && !can('cash.approve')) { kudix_stop(403, 'You do not have access', 'The accountant confirms the cash.'); } require_writable_tenant('savings'); $sum = '0'; $ok = attempt(function () use ($t, &$sum): void { $sum = confirm_figures($t, business_day($t), (int) input('row', 20), input('amount', 50)); });
    if ($ok) { flash('success', 'Confirmed. ' . money($sum) . ' is now in the vault.'); } redirect('day_close.php');
}
if ($_SERVER['REQUEST_METHOD'] === 'POST' && in_array($do = input('do', 20), ['close_till', 'cancel_handover'], true)) {
    csrf_check(); require_permission($do === 'close_till' ? 'teller_sessions.approve' : 'periods.close'); require_writable_tenant(); $said = '';
    $ok = attempt(function () use ($do, $t, &$said): void { $row = (int) input('row', 20); $why = input('reason', 500); $said = $do === 'close_till' ? close_left_till($t, $row, input('counted', 20), $why) : cancel_handover($t, $row, $why); });
    if ($ok) { flash('success', $said); } redirect('day_close.php');
}
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check(); $reach = require_permission('periods.close'); require_writable_tenant(); set_time_limit(600); $report = [];
    $ok = attempt(function () use ($t, $me, $reach, &$report): void {
        need($reach === 'tenant', 'Only someone who works across the whole institution can close the day.'); $started = gmdate('Y-m-d H:i:s'); q('SELECT id FROM tenant_settings WHERE tenant_id = ? FOR UPDATE', [$t]); $day = business_day($t); $today = $day['business_date'];
        need(input('today', 10) === $today, 'This day has already been closed. Nothing was done again.'); $next = input('next', 10); need($next !== '', 'Choose the next business date.'); need(parse_date($next) !== null && $next > $today, 'The next business date must be after ' . show_date($today) . '.'); need($next <= max((new DateTimeImmutable($day['calendar_date']))->modify('+7 days')->format('Y-m-d'), (new DateTimeImmutable($today))->modify('+1 day')->format('Y-m-d')), 'The next business date can be at most 7 days from now.'); need((new DateTimeImmutable($today))->diff(new DateTimeImmutable($next))->days <= 366, 'Move the date by at most one year at a time.');
        $stop = day_blockers($t); need($stop === [], 'The day cannot close yet. ' . implode(' ', array_slice(array_column($stop, 0), 0, 3)));
        $report = ['accounts_earning' => 0, 'interest_paid' => 0, 'fees_taken' => 0, 'fees_not_covered' => 0]; if (gf_only()) { $report['tills_closed'] = close_empty_tills($t, $day); }
        for ($d = new DateTimeImmutable($today); ($date = $d->format('Y-m-d')) < $next; $d = $d->modify('+1 day')) {
            $report['accounts_earning'] = max($report['accounts_earning'], accrue_interest($t, $day, $date));
            $report['loans_earning'] = max($report['loans_earning'] ?? 0, accrue_loans($t, $day, $date)); $report['loan_penalties'] = ($report['loan_penalties'] ?? 0) + age_loans($t, $day, $date);
            $report['deposits_earning'] = max($report['deposits_earning'] ?? 0, accrue_deposits($t, $day, $date));
            if ($date === $d->format('Y-m-t')) { $report['interest_paid'] += pay_interest($t, $day, $date); [$x, $y] = take_fees($t, $day, $date); $report['fees_taken'] += $x; $report['fees_not_covered'] += $y; }
        }
        $quiet = q("SELECT a.id FROM savings_accounts a JOIN savings_products p ON p.tenant_id = a.tenant_id AND p.id = a.savings_product_id WHERE a.tenant_id = ? AND a.status = 'active' AND p.dormancy_days IS NOT NULL AND DATEDIFF(?, COALESCE(a.last_transaction_on, a.opened_on)) >= p.dormancy_days FOR UPDATE", [$t, $next])->fetchAll(PDO::FETCH_COLUMN);
        foreach ($quiet as $id) { q("UPDATE savings_accounts SET status = 'dormant' WHERE tenant_id = ? AND id = ?", [$t, $id]); savings_event($t, (int) $id, 'dormant', 'active', 'dormant', 'No activity for the period set in the product'); $x = one('SELECT customer_id, account_number FROM savings_accounts WHERE tenant_id = ? AND id = ?', [$t, $id]); tell_customer($t, 'savings.dormant', (int) $x['customer_id'], ['account' => $x['account_number']], $x['account_number'] . ':' . $next); } $report['accounts_now_dormant'] = count($quiet);
        $old = q("SELECT c.id, c.branch_id FROM customers c JOIN customer_individuals i ON i.tenant_id = c.tenant_id AND i.customer_id = c.id WHERE c.tenant_id = ? AND c.kyc_status = 'approved' AND i.id_expires_on < ? FOR UPDATE", [$t, $next])->fetchAll();
        foreach ($old as $c) { q("UPDATE customers SET kyc_status = 'expired' WHERE tenant_id = ? AND id = ?", [$t, $c['id']]); audit('customer.kyc_expired', 'success', ['branch_id' => $c['branch_id'], 'target_type' => 'customer', 'target_id' => $c['id'], 'reason' => 'The ID has expired']); tell_customer($t, 'customer.kyc', (int) $c['id'], [], $c['id'] . ':' . $next); } $report['kyc_expired'] = count($old);
        q("UPDATE customer_documents SET status = 'expired' WHERE tenant_id = ? AND status IN ('pending','approved') AND expires_on < ?", [$t, $next]);
        // Cash was never moved for these requests. The teller asks again if the customer returns.
        $report['requests_expired'] = q("UPDATE approval_requests SET status = 'expired' WHERE tenant_id = ? AND status IN ('pending','approved') AND action_code IN ('savings.deposit','savings.withdrawal','savings.transfer','savings.charge','susu.payout','loan.repayment','loan.gf_repayment','agent.withdrawal','agent.settlement','agent.commission','fixed_deposit.payout','fixed_deposit.break','fixed_deposit.renew')", [$t])->rowCount();
        q('UPDATE tenant_settings SET business_date = ? WHERE tenant_id = ?', [$next, $t]);
        $report['deposits_matured'] = mature_deposits($t, $next); $report['expenses_prepared'] = prepare_expenses($t, $day, $next); q('DELETE FROM notifications WHERE tenant_id = ? AND created_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 180 DAY)', [$t]); q('DELETE FROM ussd_sessions WHERE tenant_id = ? AND created_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 30 DAY)', [$t]);
        foreach (q("SELECT DISTINCT savings_account_id FROM savings_schedules WHERE tenant_id = ? AND due_date < ? AND status IN ('due','part_paid') ORDER BY savings_account_id", [$t, $next])->fetchAll(PDO::FETCH_COLUMN) as $id) { refresh_schedule($t, (int) $id); }
        foreach (q("SELECT DISTINCT s.susu_account_id FROM susu_schedules s JOIN susu_accounts a ON a.tenant_id = s.tenant_id AND a.id = s.susu_account_id AND a.cycle_no = s.cycle_no AND a.status IN ('active','suspended') WHERE s.tenant_id = ? AND s.due_date < ? AND s.status IN ('due','part_paid') ORDER BY s.susu_account_id", [$t, $next])->fetchAll(PDO::FETCH_COLUMN) as $id) { refresh_susu($t, (int) $id); }
        $report['missed_susu'] = (int) q("SELECT COUNT(*) FROM susu_schedules WHERE tenant_id = ? AND status = 'missed' AND due_date >= ? AND due_date < ?", [$t, $today, $next])->fetchColumn(); $report['collectors_holding'] = (int) q("SELECT COUNT(*) FROM cash_accounts WHERE tenant_id = ? AND cash_type = 'collector' AND balance > 0", [$t])->fetchColumn();
        $report['agents_owing'] = (int) q('SELECT COUNT(*) FROM agent_wallets WHERE tenant_id = ? AND balance < 0', [$t])->fetchColumn(); $report['cash_between_branches'] = (int) q("SELECT COUNT(*) FROM cash_transfers WHERE tenant_id = ? AND status = 'dispatched' AND transfer_type = 'branch_transfer'", [$t])->fetchColumn(); $report['loans_overdue'] = (int) q("SELECT COUNT(*) FROM loans WHERE tenant_id = ? AND status = 'in_arrears'", [$t])->fetchColumn();
        $report['missed_contributions'] = (int) q("SELECT COUNT(*) FROM savings_schedules WHERE tenant_id = ? AND status = 'missed' AND due_date >= ? AND due_date < ?", [$t, $today, $next])->fetchColumn();
        $report['checks'] = array_map(static fn($c) => ['name' => $c[0], 'records' => $c[1], 'ledger' => $c[2], 'agrees' => bccomp($c[1], $c[2], 4) === 0], day_checks($t)); $report['next'] = $next; $report['closed_by'] = $me['full_name'];
        q("INSERT INTO job_runs (tenant_id, job_name, business_date, status, started_at, finished_at, records_processed, message) VALUES (?, 'day_close', ?, 'succeeded', ?, UTC_TIMESTAMP(), ?, ?)", [$t, $today, $started, $report['accounts_earning'], json_encode($report, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE)]);
        audit('day.closed', 'success', ['target_type' => 'business_day', 'target_id' => $today, 'before' => ['business_date' => $today], 'after' => $report]);
    });
    if ($ok) { flash('success', 'Day closed. The business date is now ' . show_date($report['next']) . '.'); foreach ($report['checks'] as $c) { if (!$c['agrees']) { flash('danger', $c['name'] . ' do not agree with the ledger. Tell your accountant today.'); } } } redirect('day_close.php');
}
$set = one('SELECT * FROM tenant_settings WHERE tenant_id = ?', [$t]); $today = $set['business_date']; $calendar = (new DateTimeImmutable('now', new DateTimeZone($set['timezone'])))->format('Y-m-d'); $cur = $set['currency']; $stop = day_blockers($t); $checks = $scope === 'tenant' ? day_checks($t) : []; $may = ($me['permissions']['periods.close'] ?? '') === 'tenant' && $me['tenant_status'] !== 'read_only';
$tomorrow = (new DateTimeImmutable($today))->modify('+1 day')->format('Y-m-d'); $last = max($tomorrow, (new DateTimeImmutable($calendar))->modify('+7 days')->format('Y-m-d'));
// No date is chosen by itself. The calendar opens at the month of the likely date and marks weekends in red.
$show = substr(min(max($tomorrow, $calendar), $last), 0, 7); $runs = q("SELECT * FROM job_runs WHERE tenant_id = ? AND job_name = 'day_close' ORDER BY id DESC LIMIT 5", [$t])->fetchAll(); $month = (new DateTimeImmutable($today))->format('Y-m-t') === $today;
$words = ['tills_closed' => 'Tills closed', 'accounts_earning' => 'Accounts earning interest', 'interest_paid' => 'Interest payments', 'fees_taken' => 'Monthly fees taken', 'fees_not_covered' => 'Accounts that could not cover the monthly fee', 'accounts_now_dormant' => 'Accounts that became dormant', 'kyc_expired' => 'Customers whose ID expired', 'requests_expired' => 'Unused requests that expired', 'missed_contributions' => 'Missed savings contributions', 'missed_susu' => 'Missed susu contributions', 'collectors_holding' => 'Collectors still holding cash', 'loans_earning' => 'Loans earning interest', 'deposits_earning' => 'Fixed deposits earning interest', 'deposits_matured' => 'Fixed deposits that matured', 'expenses_prepared' => 'Repeating expenses prepared', 'loan_penalties' => 'Loan penalties added', 'loans_overdue' => 'Overdue loans', 'agents_owing' => 'Agents who owe money', 'cash_between_branches' => 'Cash still on the way between branches']; $holding = q("SELECT u.full_name, c.balance, b.name AS branch FROM cash_accounts c JOIN users u ON u.tenant_id = c.tenant_id AND u.id = c.custodian_user_id JOIN branches b ON b.tenant_id = c.tenant_id AND b.id = c.branch_id WHERE c.tenant_id = ? AND c.cash_type = 'collector' AND c.balance > 0 ORDER BY c.balance DESC", [$t])->fetchAll();
$live = $me['tenant_status'] !== 'read_only';
/** What the person can do here about one unfinished item. */
$finish = static function (array $x) use ($me, $live, $may, $cur): string {
    [, $what, $id, $d] = $x; $row = '<input type="hidden" name="row" value="' . $id . '">'; $why = static fn(string $label) => field('reason', $label, '', 'text', ['required' => true, 'maxlength' => 500, 'suffix' => $what . $id]); $reach = $me['permissions']['teller_sessions.approve'] ?? '';
    if ($what === 'till' && gf_only() && (int) $d['user_id'] === (int) $me['id']) { return '<small>Somebody else counts your own till.</small>'; } if ($what === 'till' && (int) $d['user_id'] === (int) $me['id']) { return '<a class="btn btn-sm btn-primary" href="till.php">Close my till</a>'; }
    if ($what === 'till' && $live && ($reach === 'tenant' || ($reach === 'branch' && in_array((int) $d['branch_id'], my_branches(), true)))) { return '<details><summary>Close this till</summary><p class="mt-2 mb-2">The records show ' . e(money($d['balance'], $cur)) . '. Count the cash before you close.</p>' . post_form('close_till', $row . '<div class="k-grid">' . field('counted', "Cash counted in $cur", '', 'text', ['required' => true, 'inputmode' => 'decimal', 'maxlength' => 20, 'autocomplete' => 'off', 'suffix' => 't' . $id]) . (gf_only() ? '' : $why('Why the officer did not close it')) . '</div>', 'Close till', '', 'btn-sm btn-primary') . '</details>'; }
    if ($what === 'handover' && $may) { return '<details><summary>Cancel this handover</summary><p class="mt-2 mb-2">Cancel it only if nobody received the cash. The amount stays recorded with the collector.</p>' . post_form('cancel_handover', $row . '<div class="k-narrow">' . $why('Reason') . '</div>', 'Cancel handover', '', 'btn-sm btn-primary') . '</details>'; }
    if ($what === 'figures') { return ''; }
    if ($what === 'transfer') { return '<a class="btn btn-sm btn-outline-secondary" href="cash_transfer.php?id=' . $id . '">Open the transfer</a>'; } if ($what === 'count') { return '<a class="btn btn-sm btn-primary" href="cash_count.php?place=' . $id . '">Count it</a>'; }
    if ($what === 'review') { return '<a class="btn btn-sm btn-outline-secondary" href="cash.php">Open Tills and vaults</a>'; } return '';
};
page_start('Day close', 'The business date is ' . show_date($today) . ($today === $calendar ? ', which is today.' : '. Today is ' . show_date($calendar) . '.'));
$sums = gf_only() && can('deposit_checks.view') ? call_over_sums($t, $me['permissions']['deposit_checks.view'], $today) : null; $people = $sums === null ? [] : call_over_people($t, $me['permissions']['deposit_checks.view'], $sums);
?>
<?php if ($people !== []): ?><section class="k-panel" id="figures"><h2>1. Cash of every officer</h2><?php figures_table($people, $sums, $today, $cur, true); ?><?php if (!can('cash.approve') && figures_open($t, $today, $cur) !== []): ?><p class="form-text mb-0">If cash is really missing, the General Manager accepts the shortage here or in the call over, with a reason.</p><?php endif; ?></section><?php shortage_box($cur, 'day'); endif; ?>
<?php $rest = $people === [] ? $stop : array_values(array_filter($stop, static fn($x) => $x[1] !== 'figures')); if ($rest !== []): ?><section class="k-panel k-panel-note"><h2><?= $people === [] ? '' : '2. ' ?>Finish these first</h2><ul class="k-todo mb-0"><?php foreach ($rest as $x): ?><li><span><?= e($x[0]) ?></span><?= $finish($x) ?></li><?php endforeach; ?></ul></section><?php endif; ?>
<section class="k-panel"><h2><?= $people === [] ? '' : ($rest === [] ? '2. ' : '3. ') ?>Close <?= e(show_date($today)) ?></h2><p>This moves to the next date<?= $month ? ', pays monthly interest and fees' : '' ?> and cannot be undone.<?php if (gf_only() && ($idle = (int) q("SELECT COUNT(*) FROM teller_sessions s JOIN tellers l ON l.tenant_id = s.tenant_id AND l.id = s.teller_id JOIN cash_accounts c ON c.tenant_id = l.tenant_id AND c.id = l.cash_account_id WHERE s.tenant_id = ? AND s.status = 'open' AND c.balance = 0", [$t])->fetchColumn()) > 0): ?> <?= $idle === 1 ? 'One open till holds nothing and closes' : $idle . ' open tills hold nothing and close' ?> together with the day.<?php endif; ?></p><?php if ($today > $calendar): ?><p class="k-bad"><strong><?= e(show_date($today)) ?> has not come yet.</strong> You do not need to close it to open the tills. Closing moves the business date further ahead.</p><?php endif; ?>
<?php if ($may): ?><form method="post" data-confirm="Close <?= e(show_date($today)) ?><?= $today > $calendar ? ', a day that has not come yet' : '' ?>? Nothing more can be posted on that date." data-confirm-label="Close day"><?= csrf_field() ?><input type="hidden" name="today" value="<?= e($today) ?>"><div class="k-narrow"><?= field('next', 'Next business date', '', 'date', ['required' => true, 'min' => $tomorrow, 'max' => $last, 'data-show' => $show], 'Weekends are red. Skip days when you are closed') ?></div><button class="btn btn-primary"<?= $stop === [] ? '' : ' disabled aria-describedby="whyNot"' ?>>Close day</button><?php if ($stop !== []): ?><p class="mt-2 mb-0" id="whyNot"><?= $rest === [] ? 'Confirm the cash of every officer first. If some is really missing, the General Manager accepts it with a reason.' : 'Finish the list above first.' ?></p><?php endif; ?></form><?php else: ?><p class="mb-0">Someone who may close periods for the whole institution does this.</p><?php endif; ?></section>
<?php if ($holding !== []): ?><section class="k-panel k-panel-note"><h2>Cash still with collectors</h2><p>The day can close, but this cash stays with the collector overnight.</p><ul class="mb-0"><?php foreach ($holding as $h): ?><li><?= e($h['full_name'] . ', ' . $h['branch'] . ': ' . money($h['balance'], $cur)) ?></li><?php endforeach; ?></ul></section><?php endif; ?>
<?php if ($checks !== []): $wrong = array_filter($checks, static fn($x) => bccomp($x[1], $x[2], 4) !== 0); $checks = array_filter($checks, static fn($x) => bccomp($x[1], '0', 4) !== 0 || bccomp($x[2], '0', 4) !== 0); ?><section class="k-panel"><details<?= $wrong === [] ? '' : ' open' ?>><summary><?= $wrong === [] ? 'Records and ledger agree' : 'Records and ledger differ' ?></summary><div class="table-responsive"><table class="table"><thead><tr><th>Check</th><th class="k-num">Records (<?= e($cur) ?>)</th><th class="k-num">Ledger (<?= e($cur) ?>)</th><th>Result</th></tr></thead><tbody><?php foreach ($checks as [$n, $a, $b]): $same = bccomp($a, $b, 4) === 0; ?><tr><td><?= e($n) ?></td><td class="k-num"><?= e(money($a)) ?></td><td class="k-num"><?= e(money($b)) ?></td><td><span class="k-status <?= $same ? 'is-good' : 'is-bad' ?>"><?= $same ? 'Agree' : 'Differ by ' . e(money(bcsub($a, $b, 4))) ?></span></td></tr><?php endforeach; ?></tbody></table></div></details></section><?php endif; ?>
<section class="k-panel"><h2>Earlier days</h2><?php if ($runs === []): ?><p class="k-empty">No day has been closed yet.</p><?php endif; foreach ($runs as $r): $x = json_decode((string) $r['message'], true) ?: []; ?><details class="mb-3"><summary><?= e(show_date($r['business_date'])) ?>, closed by <?= e($x['closed_by'] ?? '-') ?> at <?= e(local_time($r['finished_at'])) ?></summary><dl class="k-facts"><?php foreach ($words as $k => $l): if (isset($x[$k])): ?><dt><?= e($l) ?></dt><dd><?= number_format((int) $x[$k]) ?></dd><?php endif; endforeach; ?><?php foreach ($x['checks'] ?? [] as $c): ?><dt><?= e($c['name']) ?></dt><dd><?= $c['agrees'] ? 'Agreed with the ledger at ' . e(money($c['records'], $cur)) : 'Did not agree: records ' . e(money($c['records'], $cur)) . ', ledger ' . e(money($c['ledger'], $cur)) ?></dd><?php endforeach; ?></dl></details><?php endforeach; ?></section>
<?php if ($may): ?><script nonce="<?= KUDIX_NONCE ?>">(() => {
  // A calendar that opens over the page when the mouse is on the date, or when the date is pressed. Saturdays and Sundays are red. No date is chosen until a person chooses one.
  const box = document.getElementById('f_next'), form = box.form, label = form.querySelector('label[for="f_next"]'), ask = form.dataset.confirm, day = 864e5, at = s => new Date(s + 'T00:00:00Z'), iso = d => d.toISOString().slice(0, 10), off = d => d.getUTCDay() % 6 === 0;
  const say = (d, o) => new Intl.DateTimeFormat('en-GB', { timeZone: 'UTC', ...o }).format(d), full = d => say(d, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' }), make = (tag, name, text) => { const x = document.createElement(tag); if (name) x.className = name; if (text) x.textContent = text; return x; };
  const wrap = make('div', 'k-pick-day'), open = make('button', 'form-control'), text = make('span'), cal = make('div', 'k-cal'), head = make('div', 'k-cal-head'), back = make('button', '', '\u2039'), next = make('button', '', '\u203a'), title = make('strong'), grid = make('div', 'k-cal-days'), note = make('p', 'k-cal-say k-bad'), min = at(box.min), max = at(box.max); let month = box.dataset.show, timer = 0, byMouse = false;
  for (const [b, n, t] of [[back, -1, 'Month before'], [next, 1, 'Next month']]) { b.type = 'button'; b.setAttribute('aria-label', t); b.addEventListener('click', () => { const d = at(month + '-01'); d.setUTCMonth(d.getUTCMonth() + n); month = iso(d).slice(0, 7); draw(); }); }
  open.type = 'button'; open.id = 'nextOpen'; label.id = 'nextName'; label.htmlFor = 'nextOpen'; text.id = 'nextText'; open.setAttribute('aria-labelledby', 'nextName nextText'); open.setAttribute('aria-describedby', 'f_next_help'); open.setAttribute('aria-expanded', 'false'); open.setAttribute('aria-controls', 'nextCal'); cal.id = 'nextCal'; cal.hidden = true; cal.setAttribute('role', 'group'); cal.setAttribute('aria-labelledby', 'nextName'); title.setAttribute('aria-live', 'polite'); note.setAttribute('role', 'status');
  const icon = make('i', 'fa-solid fa-calendar-days'); icon.setAttribute('aria-hidden', 'true'); open.append(icon, text); head.append(back, title, next); cal.append(head, grid); wrap.append(open, cal); box.hidden = true; box.required = false; box.after(wrap, note);
  const draw = () => {
    const first = at(month + '-01'), end = new Date(Date.UTC(first.getUTCFullYear(), first.getUTCMonth() + 1, 0)); title.textContent = say(first, { month: 'long', year: 'numeric' }); back.disabled = first <= min; next.disabled = end >= max; grid.replaceChildren();
    ['Mo', 'Tu', 'We', 'Th', 'Fr', 'Sa', 'Su'].forEach((t, n) => { const h = make('span', n > 4 ? 'is-off' : '', t); h.setAttribute('aria-hidden', 'true'); grid.append(h); }); for (let n = (first.getUTCDay() + 6) % 7; n > 0; n--) grid.append(make('i'));
    for (let d = first; d <= end; d = new Date(+d + day)) { const b = make('button', off(d) ? 'is-off' : '', String(d.getUTCDate())), v = iso(d); b.type = 'button'; b.dataset.day = v; b.disabled = d < min || d > max; b.setAttribute('aria-pressed', v === box.value); b.setAttribute('aria-label', full(d) + (off(d) ? ', weekend' : '')); grid.append(b); }
  };
  const tell = () => {
    const d = box.value === '' ? null : at(box.value), rest = d !== null && off(d); text.textContent = d === null ? 'Choose the date' : full(d); open.classList.toggle('is-empty', d === null); open.classList.toggle('is-off', rest); note.textContent = rest ? 'This is a weekend. Choose it only if you work on that day.' : '';
    form.dataset.confirm = ask + (d === null ? '' : rest ? ' The next day, ' + full(d) + ', is a weekend.' : ' The next day is ' + full(d) + '.');
  };
  const show = mouse => { clearTimeout(timer); if (!cal.hidden) return; byMouse = mouse; draw(); cal.classList.remove('is-up'); cal.hidden = false; open.setAttribute('aria-expanded', 'true'); const r = cal.getBoundingClientRect(); cal.classList.toggle('is-up', r.bottom > innerHeight - 6 && open.getBoundingClientRect().top > r.height + 70); };
  const shut = stay => { clearTimeout(timer); if (cal.hidden) return; const inside = cal.contains(document.activeElement); cal.hidden = true; open.setAttribute('aria-expanded', 'false'); if (stay || inside) open.focus({ preventScroll: true }); };
  wrap.addEventListener('pointerenter', ev => { if (ev.pointerType !== 'mouse') return; clearTimeout(timer); timer = setTimeout(() => show(true), 90); });
  wrap.addEventListener('pointerleave', ev => { if (ev.pointerType !== 'mouse') return; clearTimeout(timer); timer = setTimeout(() => shut(false), 260); });
  open.addEventListener('click', ev => { if (cal.hidden) { show(false); if (ev.detail === 0) (grid.querySelector('[aria-pressed=true]') || grid.querySelector('[data-day]:not(:disabled)') || next).focus(); } else if (byMouse) { byMouse = false; } else { shut(true); } });
  grid.addEventListener('click', ev => { const b = ev.target.closest('[data-day]'); if (!b) return; box.value = b.dataset.day; tell(); shut(true); });
  document.addEventListener('keydown', ev => { if (ev.key === 'Escape' && !cal.hidden) { ev.preventDefault(); shut(wrap.contains(document.activeElement)); } });
  document.addEventListener('pointerdown', ev => { if (!wrap.contains(ev.target)) shut(false); }); wrap.addEventListener('focusout', ev => { if (ev.relatedTarget && !wrap.contains(ev.relatedTarget)) shut(false); });
  form.addEventListener('submit', ev => { if (box.value === '') { ev.preventDefault(); note.textContent = 'Choose the next business date.'; open.focus(); show(false); } }); tell();
})();</script><?php endif; ?>
<?php
page_end();

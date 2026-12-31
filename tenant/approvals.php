<?php
declare(strict_types=1);
/**
 * KUDIX MICRO BANKING: tenant/approvals.php
 * Requests waiting for a second person: review, approve, reject and carry out.
 * Permission: approvals.view, .approve, and the permission of each action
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

// KUDIX:BLOCK PROVIDERS START
// Calls to payment and message providers. This part only talks to a provider and reports what it said; it never touches balances.
//
//  * Every answer becomes one form: state (pending, successful, failed, missing or unknown), amount, currency, reference, provider_reference, fee, message.
//  * "Accepted" is never "paid". Only a status answer fetched by KUDIX itself, or a second person for a bank transfer, can say successful.
//  * No answer, or an answer that cannot be read, is "unknown". It is asked again later and never sent twice.
//  * Addresses must be public https addresses. Secrets are never logged and never stored with an answer.

// Code => [name, category, takes payments, sends payments, plain settings, secret settings]. A setting is [label, help, starting value, required].
const PROVIDERS = [
    'mtn_momo' => ['MTN Mobile Money', 'mobile_money', true, true, ['target' => ['Target environment', 'MTN gives you this name with your live approval', 'mtnghana', true], 'address' => ['API address', 'Leave empty for the usual one', '', false], 'only_from' => ['Accept alerts only from', 'Internet addresses of your provider, separated by commas. Ask them for the list. Empty accepts every address', '', false]],
        ['collect_key' => ['Collections: subscription key', '', '', false], 'collect_user' => ['Collections: API user', '', '', false], 'collect_secret' => ['Collections: API key', '', '', false], 'pay_key' => ['Disbursements: subscription key', '', '', false], 'pay_user' => ['Disbursements: API user', '', '', false], 'pay_secret' => ['Disbursements: API key', '', '', false]]],
    'paystack' => ['Paystack', 'card_gateway', true, true, ['email' => ['Email for customers without one', 'Paystack asks for an email address with every payment', '', true], 'address' => ['API address', 'Leave empty for the usual one', '', false]], ['secret' => ['Secret key', 'Starts with sk_test_ or sk_live_', '', true]]],
    'telecel_cash' => ['Telecel Cash', 'mobile_money', true, true, 'payment', 'payment'], 'at_money' => ['AT Money', 'mobile_money', true, true, 'payment', 'payment'],
    'bank_manual' => ['Bank transfer, checked by staff', 'bank', true, true, [], []],
    'sms_http' => ['SMS gateway', 'sms', false, false, 'sms', 'sms'],
    'smtp' => ['Email server', 'email', false, false, ['host' => ['Mail server', 'For example smtp.example.com', '', true], 'port' => ['Port', '465, 587, 2525 or 25', '587', true], 'security' => ['Security', 'tls, ssl or none', 'tls', true], 'username' => ['Username', '', '', false], 'from' => ['Sender address', '', '', true], 'from_name' => ['Sender name', '', '', false]], ['password' => ['Password', '', '', false]]],
];
const SMS_BODY = '{"to":"{to_plain}","from":"{sender}","message":"{message}"}';
// Providers whose interface is known only from the merchant's own contract. The administrator copies the details from that document.
const OPEN_SETTINGS = [
    'payment' => ['base' => ['API address', 'https:// and the first part shared by every call', '', true], 'auth' => ['Sign in with', 'bearer, basic, header or none', 'bearer', true], 'auth_header' => ['Header name', 'Only for "header"', '', false],
        'collect_path' => ['Take payment: path', '', '', false], 'collect_body' => ['Take payment: JSON to send', 'May use {reference} {amount} {amount_minor} {currency} {phone} {phone_local} {phone_plain} {note} {merchant} {callback}', '{"reference":"{reference}","amount":"{amount}","currency":"{currency}","phone":"{phone_plain}"}', false],
        'pay_path' => ['Send payment: path', '', '', false], 'pay_body' => ['Send payment: JSON to send', 'The same words can be used', '{"reference":"{reference}","amount":"{amount}","currency":"{currency}","phone":"{phone_plain}"}', false],
        'status_path' => ['Ask for the result: path', 'Use {reference} where the payment reference goes', '', true], 'status_field' => ['Answer: status', 'Where the value sits, for example data.status', 'status', true], 'paid_words' => ['Means paid', 'Separate words with commas', 'SUCCESSFUL,SUCCESS,PAID', true], 'failed_words' => ['Means failed', '', 'FAILED,DECLINED,CANCELLED,REJECTED', true],
        'amount_field' => ['Answer: amount', '', 'amount', true], 'amount_unit' => ['Amount is in', 'major (cedis) or minor (pesewas)', 'major', true], 'currency_field' => ['Answer: currency', '', 'currency', true], 'reference_field' => ['Answer: our reference', '', 'reference', true], 'id_field' => ['Answer: provider reference', '', 'transaction_id', false], 'fee_field' => ['Answer: fee', '', '', false], 'message_field' => ['Answer: message', '', 'message', false], 'sign_header' => ['Alerts: signature header', 'The header that carries HMAC-SHA256 of the message', 'X-Signature', false], 'notice_field' => ['Alerts: our reference', '', 'reference', false], 'only_from' => ['Accept alerts only from', 'Internet addresses of your provider, separated by commas. Ask them for the list. Empty accepts every address', '', false]],
    'sms' => ['base' => ['Send address', 'The full https address. May use {key} for the API key', '', true], 'auth' => ['Sign in with', 'bearer, basic, header or none', 'bearer', true], 'auth_header' => ['Header name', 'Only for "header"', '', false], 'format' => ['Send as', 'json, form or link (everything is in the address)', 'json', true], 'sender' => ['Sender ID', 'As approved by your SMS provider, up to 11 letters', '', true], 'body' => ['What to send', 'May use {to} {to_plain} {to_local} {message} {sender} {id}. Leave empty for a link', SMS_BODY, false],
        'ok_field' => ['Answer: accepted', 'Leave empty when any answer without an error is enough', '', false], 'ok_words' => ['Means accepted', '', 'success,sent,queued,accepted,0', false], 'id_field' => ['Answer: message number', '', 'message_id', false], 'report_id' => ['Delivery report: message number', '', 'message_id', false], 'report_status' => ['Delivery report: status', '', 'status', false], 'delivered_words' => ['Means delivered', '', 'delivered,DELIVRD', false], 'undelivered_words' => ['Means not delivered', '', 'failed,undelivered,rejected,expired', false], 'only_from' => ['Accept alerts only from', 'Internet addresses of your provider, separated by commas. Ask them for the list. Empty accepts every address', '', false]]
];
const OPEN_SECRETS = ['payment' => ['username' => ['API username', 'Only for "basic"', '', false], 'secret' => ['API key, token or password', '', '', false], 'sign_key' => ['Signing key for alerts', '', '', false]], 'sms' => ['username' => ['API username', 'Only for "basic"', '', false], 'secret' => ['API key, token or password', '', '', false]]];
const NETWORKS = ['mtn' => 'MTN', 'telecel' => 'Telecel', 'at' => 'AT'];

const UNREADABLE = 'The saved keys can no longer be read. Enter them again under Connections.';
function provider_fields(string $code): array { $p = PROVIDERS[$code]; return [is_string($p[4]) ? OPEN_SETTINGS[$p[4]] : $p[4], is_string($p[5]) ? OPEN_SECRETS[$p[5]] : $p[5]]; }
/** One provider connection with its settings, and its secrets when asked for. */
function integration(int $t, int $id, bool $secrets = false): ?array
{
    $i = one('SELECT i.*, p.code, p.name AS provider, p.category FROM tenant_integrations i JOIN payment_providers p ON p.id = i.provider_id WHERE i.tenant_id = ? AND i.id = ?', [$t, $id]); if ($i === null) { return null; }
    $i['set'] = json_decode((string) $i['settings'], true) ?: []; $i['secret'] = []; $i['unreadable'] = false;
    // Without the key they were saved with (kudix.json), saved passwords cannot be read. Nothing is then sent to the provider.
    if ($secrets && $i['credentials_encrypted'] !== null) { try { $i['secret'] = json_decode(decrypt_secret($i['credentials_encrypted'], "integration:$t:$id"), true) ?: []; } catch (RuntimeException) { $i['unreadable'] = true; kudix_log('warning', "Saved keys of connection $id cannot be read"); } } return $i;
}
/** Active connections that can take ("collect") or send ("pay") money. */
function payment_routes(int $t, string $way): array
{
    $r = []; foreach (q('SELECT i.id FROM tenant_integrations i JOIN payment_providers p ON p.id = i.provider_id WHERE i.tenant_id = ? AND i.is_active = 1 ORDER BY i.label', [$t])->fetchAll(PDO::FETCH_COLUMN) as $id) { $i = integration($t, (int) $id); if ((PROVIDERS[$i['code']][$way === 'collect' ? 2 : 3] ?? false) && ($i['set']['no_' . $way] ?? '') !== '1') { $r[(int) $id] = $i; } } return $r;
}
/** The internet address of a public host, or an exception. Private and local addresses are refused, so a setting can never reach into the server's own network. */
function public_address(string $host): string
{
    $all = filter_var($host, FILTER_VALIDATE_IP) ? [$host] : (gethostbynamel($host) ?: []); if ($all === []) { foreach (@dns_get_record($host, DNS_AAAA) ?: [] as $x) { $all[] = $x['ipv6']; } } need($all !== [], "The address $host was not found.");
    foreach ($all as $ip) { need(filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false && !preg_match('/^(100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::ffff:|64:ff9b:)/i', $ip), "The address $host is not a public internet address."); } return $all[0];
}
/** One request. Returns [HTTP status or 0, body, error text or null, true when the request may have reached the provider]. Redirects are never followed. */
function http_call(string $method, string $url, array $headers, ?string $body = null, string $basic = ''): array
{
    $u = parse_url($url); need(is_array($u) && isset($u['scheme'], $u['host']) && !isset($u['user']), 'The provider address is not valid.'); $local = !$GLOBALS['isProduction'] && !empty($GLOBALS['config']['allow_local_providers']) && $u['host'] === '127.0.0.1'; need($local || $u['scheme'] === 'https', 'Provider addresses must start with https://.');
    $port = $u['port'] ?? ($u['scheme'] === 'https' ? 443 : 80); $c = curl_init($url); $o = [CURLOPT_CUSTOMREQUEST => $method, CURLOPT_FOLLOWLOCATION => false, CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_TIMEOUT => 30, CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_PROTOCOLS => $local ? CURLPROTO_HTTP | CURLPROTO_HTTPS : CURLPROTO_HTTPS, CURLOPT_USERAGENT => 'KUDIX', CURLOPT_HTTPHEADER => array_map(static fn($k, $v) => $k . ': ' . str_replace(["\r", "\n"], '', $v), array_keys($headers), $headers), CURLOPT_PROXY => ''];
    if (!$local) { $ip = public_address($u['host']); $o[CURLOPT_RESOLVE] = [$u['host'] . ":$port:" . (str_contains($ip, ':') ? "[$ip]" : $ip)]; if ((string) ini_get('curl.cainfo') === '' && defined('CURLSSLOPT_NATIVE_CA')) { $o[CURLOPT_SSL_OPTIONS] = CURLSSLOPT_NATIVE_CA; } }
    if ($body !== null) { $o[CURLOPT_POSTFIELDS] = $body; } elseif ($method === 'POST') { $o[CURLOPT_POSTFIELDS] = ''; } if ($basic !== '') { $o[CURLOPT_USERPWD] = $basic; $o[CURLOPT_HTTPAUTH] = CURLAUTH_BASIC; }
    $got = ''; $o[CURLOPT_WRITEFUNCTION] = static function ($c, string $part) use (&$got): int { if (strlen($got) + strlen($part) > 1048576) { return 0; } $got .= $part; return strlen($part); };
    curl_setopt_array($c, $o); curl_exec($c); $no = curl_errno($c); $error = $no === 0 ? null : curl_strerror($no); $status = (int) curl_getinfo($c, CURLINFO_RESPONSE_CODE); $sent = !in_array($no, [CURLE_COULDNT_RESOLVE_HOST, CURLE_COULDNT_CONNECT, CURLE_SSL_CONNECT_ERROR, 60, 77], true); curl_close($c); return [$error === null ? $status : 0, $got, $error, $sent];
}
/** A value inside a JSON answer, addressed as data.status or items.0.id. */
function pick(mixed $from, string $path): ?string { if ($path === '') { return null; } foreach (explode('.', $path) as $k) { if (!is_array($from) || !array_key_exists($k, $from)) { return null; } $from = $from[$k]; } return is_scalar($from) ? (is_bool($from) ? ($from ? 'true' : 'false') : (string) $from) : null; }
/** Puts values into a JSON text. Each value is escaped, so a name can never change the message around it. */
function fill_json(string $text, array $v): string { $r = []; foreach ($v as $k => $x) { $r['{' . $k . '}'] = substr(json_encode((string) $x, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), 1, -1); } return strtr($text, $r); }
function word_in(?string $v, string $words): bool { return $v !== null && in_array(strtolower(trim($v)), array_map(static fn($w) => strtolower(trim($w)), explode(',', $words)), true); }
/** An amount from a provider as an exact decimal, or null when it cannot be read. */
function provider_amount(?string $v, bool $minor): ?string { $v = str_replace(',', '', (string) $v); return preg_match('/^\d{1,15}(\.\d{1,8})?$/', $v) ? ($minor ? bcdiv($v, '100', 4) : bcadd($v, '0', 4)) : null; }
function uuid4(): string { $b = random_bytes(16); $b[6] = chr(ord($b[6]) & 15 | 64); $b[8] = chr(ord($b[8]) & 63 | 128); return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4)); }
/** What may be kept from an answer: short values only, with personal numbers shortened and anything that looks like a secret left out. */
function safe_answer(mixed $v, int $deep = 0): mixed
{
    if (is_array($v)) { $r = []; foreach (array_slice($v, 0, 30, true) as $k => $x) { if (preg_match('/token|secret|password|authori[sz]ation|signature|api.?key|otp|pin/i', (string) $k)) { continue; } if ($deep < 4) { $r[$k] = safe_answer($x, $deep + 1); } } return $r; }
    return is_string($v) ? preg_replace('/(?<!\d)(\+?\d{4})\d{4,8}(\d{3})(?!\d)/', '$1****$2', mb_substr($v, 0, 200)) : $v;
}
function answer(string $state, string $message = '', array $more = []): array { return ['state' => $state, 'message' => mb_substr($message, 0, 200)] + $more + ['amount' => null, 'currency' => null, 'reference' => null, 'provider_reference' => null, 'fee' => null, 'next' => null, 'raw' => null]; }

/**
 * Asks a payment provider. $what: collect, pay, code (the customer's one-time code), status or test.
 * $x: reference, provider_reference, amount, currency, phone (+233...), network, name, email, note, direction, callback, code.
 */
function ask_provider(array $i, string $what, array $x = []): array
{
    $cannot = $what === 'status' ? 'unknown' : 'failed'; if ($i['unreadable']) { return answer($cannot, UNREADABLE, ['sent' => false]); }
    try { return match ($i['code']) { 'mtn_momo' => ask_mtn($i, $what, $x), 'paystack' => ask_paystack($i, $what, $x), 'telecel_cash', 'at_money' => ask_open($i, $what, $x), default => answer('unknown', 'This connection is checked by staff.') }; }
    catch (DomainException $e) { return answer($cannot, $e->getMessage(), ['sent' => false]); }
}
function ask_mtn(array $i, string $what, array $x): array
{
    static $tokens = []; $live = $i['environment'] === 'live'; $base = rtrim(($i['set']['address'] ?? '') ?: ($live ? 'https://proxy.momoapi.mtn.com' : 'https://sandbox.momodeveloper.mtn.com'), '/'); $target = $live ? ($i['set']['target'] ?? 'mtnghana') : 'sandbox'; $cur = $live ? ($x['currency'] ?? 'GHS') : 'EUR';
    $side = $what === 'pay' || ($x['direction'] ?? '') === 'payout' ? 'pay' : 'collect'; if ($what === 'test' && ($i['secret']['collect_user'] ?? '') === '') { $side = 'pay'; } $product = $side === 'pay' ? 'disbursement' : 'collection'; $s = static fn(string $k): string => (string) ($i['secret'][$side . '_' . $k] ?? '');
    need($s('key') !== '' && $s('user') !== '' && $s('secret') !== '', 'The MTN ' . ($side === 'pay' ? 'disbursement' : 'collection') . ' keys are not filled in.'); $at = $i['id'] . $side;
    if (($tokens[$at][1] ?? 0) < time()) {
        [$status, $body, $error] = http_call('POST', "$base/$product/token/", ['Ocp-Apim-Subscription-Key' => $s('key')], '', $s('user') . ':' . $s('secret')); $j = json_decode($body, true);
        if ($status !== 200 || !is_string($j['access_token'] ?? null)) { $said = $error ?? "MTN refused to sign in (answer $status)."; return $what === 'status' ? answer('unknown', $said) : answer($what === 'test' || $status > 0 || $error !== null ? 'failed' : 'unknown', $said, ['sent' => false]); } $tokens[$at] = [$j['access_token'], time() + min(3000, max(60, (int) ($j['expires_in'] ?? 3600) - 120))];
    }
    $head = ['Authorization' => 'Bearer ' . $tokens[$at][0], 'Ocp-Apim-Subscription-Key' => $s('key'), 'X-Target-Environment' => $target];
    if ($what === 'test') { [$status, , $error] = http_call('GET', "$base/$product/v1_0/account/balance", $head); return $status === 200 ? answer('successful', 'MTN accepted the keys.') : answer(in_array($status, [401, 403], true) ? 'failed' : 'successful', $error ?? "MTN accepted the sign-in keys. The balance question gave answer $status."); }
    $path = $side === 'pay' ? 'transfer' : 'requesttopay';
    if ($what === 'status') {
        if (($x['provider_reference'] ?? '') === '') { return answer('missing', 'The payment never reached MTN.'); } [$status, $body, $error] = http_call('GET', "$base/$product/v1_0/$path/" . rawurlencode($x['provider_reference']), $head); $j = json_decode($body, true); if ($status === 404) { return answer('missing', 'MTN has no record of this payment.'); } if ($status !== 200 || !is_array($j)) { return answer('unknown', $error ?? "MTN gave answer $status."); }
        $why = $j['reason'] ?? ''; $why = is_array($why) ? (string) ($why['message'] ?? $why['code'] ?? '') : (string) $why; $ref = pick($j, 'externalId'); $state = ['SUCCESSFUL' => 'successful', 'FAILED' => 'failed', 'REJECTED' => 'failed', 'TIMEOUT' => 'failed'][strtoupper((string) ($j['status'] ?? ''))] ?? 'pending';
        // The test service only knows euros. The number is still compared exactly.
        return answer($state, str_replace('_', ' ', ucfirst(strtolower($why))), ['amount' => provider_amount(pick($j, 'amount'), false), 'currency' => !$live && pick($j, 'currency') === 'EUR' ? ($x['currency'] ?? 'GHS') : pick($j, 'currency'), 'reference' => $ref, 'provider_reference' => $x['provider_reference'], 'raw' => $j]);
    }
    $who = ['partyIdType' => 'MSISDN', 'partyId' => ltrim((string) $x['phone'], '+')]; $send = ['amount' => bcadd($x['amount'], '0', 2), 'currency' => $cur, 'externalId' => $x['reference'], ($side === 'pay' ? 'payee' : 'payer') => $who, 'payerMessage' => mb_substr((string) $x['note'], 0, 60), 'payeeNote' => mb_substr((string) $x['note'], 0, 60)];
    if (($x['callback'] ?? '') !== '') { $head['X-Callback-Url'] = $x['callback']; }
    [$status, $body, $error, $sent] = http_call('POST', "$base/$product/v1_0/$path", $head + ['X-Reference-Id' => $x['provider_reference'], 'Content-Type' => 'application/json'], json_encode($send, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)); $j = json_decode($body, true);
    if ($status === 202) { return answer('pending', 'Sent to MTN.', ['provider_reference' => $x['provider_reference'], 'next' => $side === 'pay' ? null : 'approve']); }
    return in_array($status, [400, 401, 403, 404, 422], true) || !$sent ? answer('failed', $error ?? 'MTN refused it: ' . (pick($j, 'message') ?? "answer $status"), ['raw' => $j, 'sent' => false]) : answer('unknown', $error ?? "MTN gave answer $status.", ['raw' => $j]);
}
function ask_paystack(array $i, string $what, array $x): array
{
    $base = rtrim(($i['set']['address'] ?? '') ?: 'https://api.paystack.co', '/'); $key = (string) ($i['secret']['secret'] ?? ''); need($key !== '', 'The Paystack secret key is not filled in.'); need(str_starts_with($key, $i['environment'] === 'live' ? 'sk_live_' : 'sk_test_'), 'This Paystack key does not belong to the ' . $i['environment'] . ' environment.');
    $go = static function (string $method, string $path, ?array $body = null) use ($base, $key): array { [$status, $text, $error, $sent] = http_call($method, $base . $path, ['Authorization' => "Bearer $key", 'Content-Type' => 'application/json'], $body === null ? null : json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)); return [$status, json_decode($text, true) ?: [], $error, $sent]; };
    $no = static fn(int $status, array $j, ?string $error, bool $sent): array => ($status >= 400 && $status < 500 && $status !== 408 && $status !== 409 && $status !== 429) || !$sent ? answer('failed', $error ?? 'Paystack refused it: ' . (pick($j, 'message') ?? "answer $status"), ['raw' => $j, 'sent' => false]) : answer('unknown', $error ?? "Paystack gave answer $status.", ['raw' => $j]);
    if ($what === 'test') { [$status, $j, $error] = $go('GET', '/balance'); return $status === 200 && ($j['status'] ?? false) === true ? answer('successful', 'Paystack accepted the key.') : answer('failed', $error ?? (pick($j, 'message') ?? "Paystack gave answer $status.")); }
    if ($what === 'status') {
        $pay = ($x['direction'] ?? '') === 'payout'; [$status, $j, $error] = $go('GET', ($pay ? '/transfer/verify/' : '/transaction/verify/') . rawurlencode($x['reference'])); if ($status === 404 || ($status === 400 && str_contains(strtolower((string) pick($j, 'message')), 'not found'))) { return answer('missing', 'Paystack has no record of this payment.'); } $d = $j['data'] ?? null; if ($status !== 200 || !is_array($d)) { return answer('unknown', $error ?? "Paystack gave answer $status."); }
        $said = strtolower((string) ($d['status'] ?? '')); $state = $said === 'success' ? 'successful' : (in_array($said, ['failed', 'abandoned', 'reversed', 'timeout', 'blocked', 'rejected'], true) ? 'failed' : 'pending'); $test = ($d['domain'] ?? '') === 'test'; if ($state === 'successful' && $i['environment'] === 'live' && $test) { return answer('unknown', 'Paystack answered with a test payment.'); }
        return answer($state, (string) (pick($d, 'gateway_response') ?? pick($d, 'reason') ?? ''), ['amount' => provider_amount(pick($d, 'amount'), true), 'currency' => pick($d, 'currency'), 'reference' => pick($d, 'reference'), 'provider_reference' => pick($d, 'id'), 'fee' => provider_amount(pick($d, 'fees') ?? pick($d, 'fee_charged'), true), 'raw' => array_intersect_key($d, array_flip(['id', 'status', 'reference', 'amount', 'currency', 'fees', 'gateway_response', 'channel', 'paid_at', 'domain', 'transfer_code', 'reason']))]);
    }
    $minor = (int) bcmul($x['amount'] ?? '0', '100', 0); $local = '0' . substr((string) ($x['phone'] ?? ''), 4);
    if ($what === 'code') { [$status, $j, $error, $sent] = $go('POST', '/charge/submit_otp', ['otp' => $x['code'], 'reference' => $x['reference']]); return $status === 200 ? answer('pending', (string) (pick($j, 'data.display_text') ?? 'Code sent. Waiting for the result.'), ['next' => pick($j, 'data.status') === 'send_otp' ? 'code' : 'approve']) : answer('pending', $error ?? 'Paystack said: ' . (pick($j, 'message') ?? "answer $status"), ['next' => 'code']); }
    if ($what === 'collect') {
        [$status, $j, $error, $sent] = $go('POST', '/charge', ['email' => $x['email'] ?: ($i['set']['email'] ?? ''), 'amount' => $minor, 'currency' => $x['currency'], 'reference' => $x['reference'], 'mobile_money' => ['phone' => $local, 'provider' => ['mtn' => 'mtn', 'telecel' => 'vod', 'at' => 'atl'][$x['network']] ?? 'mtn']]); if ($status !== 200) { return $no($status, $j, $error, $sent); }
        return answer('pending', (string) (pick($j, 'data.display_text') ?? pick($j, 'message') ?? 'Sent to Paystack.'), ['next' => pick($j, 'data.status') === 'send_otp' ? 'code' : 'approve']);
    }
    [$status, $j, $error] = $go('POST', '/transferrecipient', ['type' => 'mobile_money', 'name' => $x['name'], 'account_number' => $local, 'bank_code' => ['mtn' => 'MTN', 'telecel' => 'VOD', 'at' => 'ATL'][$x['network']] ?? 'MTN', 'currency' => $x['currency']]); $to = pick($j, 'data.recipient_code'); if ($to === null) { return answer('failed', $error ?? 'Paystack did not accept the receiver: ' . (pick($j, 'message') ?? "answer $status"), ['sent' => false]); }
    [$status, $j, $error, $sent] = $go('POST', '/transfer', ['source' => 'balance', 'amount' => $minor, 'currency' => $x['currency'], 'recipient' => $to, 'reference' => $x['reference'], 'reason' => mb_substr((string) $x['note'], 0, 100)]); if ($status !== 200) { return $no($status, $j, $error, $sent); }
    return answer('pending', pick($j, 'data.status') === 'otp' ? 'Paystack asks for a code to release transfers. Finish it in your Paystack account, or switch that code off there.' : 'Sent to Paystack.');
}
/** The way to sign in to a provider that is set up from its own document. Returns [headers, basic]. */
function open_sign_in(array $i): array { $key = (string) ($i['secret']['secret'] ?? ''); return match ($i['set']['auth'] ?? 'none') { 'bearer' => [['Authorization' => "Bearer $key"], ''], 'basic' => [[], ($i['secret']['username'] ?? '') . ":$key"], 'header' => [[($i['set']['auth_header'] ?? '') ?: 'X-Api-Key' => $key], ''], default => [[], ''] }; }
function ask_open(array $i, string $what, array $x): array
{
    $s = $i['set']; [$head, $basic] = open_sign_in($i); $base = rtrim((string) ($s['base'] ?? ''), '/'); $phone = (string) ($x['phone'] ?? '');
    if ($what === 'test') { need($base !== '' && ($s['status_path'] ?? '') !== '', 'Fill in the API address and the path for results first.'); $x = ['reference' => 'kudix-test-' . bin2hex(random_bytes(4))]; }
    $v = ['reference' => $x['reference'], 'amount' => bcadd($x['amount'] ?? '0', '0', 2), 'amount_minor' => bcmul($x['amount'] ?? '0', '100', 0), 'currency' => $x['currency'] ?? '', 'phone' => $phone, 'phone_plain' => ltrim($phone, '+'), 'phone_local' => '0' . substr($phone, 4), 'note' => $x['note'] ?? '', 'merchant' => (string) $i['merchant_id'], 'callback' => $x['callback'] ?? ''];
    if ($what === 'status' || $what === 'test') {
        [$status, $body, $error] = http_call('GET', $base . strtr($s['status_path'], ['{reference}' => rawurlencode($v['reference']), '{merchant}' => rawurlencode($v['merchant'])]), $head + ['Accept' => 'application/json'], null, $basic); $j = json_decode($body, true);
        if ($what === 'test') { return $error !== null ? answer('failed', $error) : (in_array($status, [401, 403], true) ? answer('failed', "The provider refused the keys (answer $status).") : ($status >= 500 || $status === 0 ? answer('failed', "The provider gave answer $status.") : answer('successful', "The provider answered ($status). Send a small real payment to finish the test."))); }
        if ($status === 404) { return answer('missing', 'The provider has no record of this payment.'); } if ($status !== 200 || !is_array($j)) { return answer('unknown', $error ?? "The provider gave answer $status."); } $said = pick($j, $s['status_field'] ?? 'status'); $minor = ($s['amount_unit'] ?? '') === 'minor';
        return answer(word_in($said, $s['paid_words'] ?? '') ? 'successful' : (word_in($said, $s['failed_words'] ?? '') ? 'failed' : 'pending'), (string) pick($j, $s['message_field'] ?? ''), ['amount' => provider_amount(pick($j, $s['amount_field'] ?? ''), $minor), 'currency' => pick($j, $s['currency_field'] ?? ''), 'reference' => pick($j, $s['reference_field'] ?? ''), 'provider_reference' => pick($j, $s['id_field'] ?? ''), 'fee' => ($s['fee_field'] ?? '') === '' ? null : provider_amount(pick($j, $s['fee_field']), $minor), 'raw' => $j]);
    }
    $path = (string) ($s[$what . '_path'] ?? ''); need($path !== '', 'This connection is not set up to ' . ($what === 'pay' ? 'send' : 'take') . ' payments.');
    [$status, $body, $error, $sent] = http_call('POST', $base . $path, $head + ['Content-Type' => 'application/json', 'Accept' => 'application/json'], fill_json($s[$what . '_body'], $v), $basic); $j = json_decode($body, true);
    if ($status >= 200 && $status < 300) { return answer('pending', (string) (pick($j, $s['message_field'] ?? '') ?? 'Sent to the provider.'), ['provider_reference' => pick($j, $s['id_field'] ?? ''), 'next' => $what === 'pay' ? null : 'approve', 'raw' => $j]); }
    return ($status >= 400 && $status < 500 && !in_array($status, [408, 409, 429], true)) || !$sent ? answer('failed', $error ?? 'The provider refused it: ' . (pick($j, $s['message_field'] ?? '') ?? "answer $status"), ['raw' => $j, 'sent' => false]) : answer('unknown', $error ?? "The provider gave answer $status.", ['raw' => $j]);
}
/**
 * Works out how to call an SMS provider from its address alone. Returns [settings, API key found inside the address].
 * An address with places for the phone and the message is called as it is, with the values filled in. Known hosts get the form their documents describe.
 * Any other address receives JSON with the key as a bearer token. Everything can still be changed under Connections.
 */
function sms_recipe(string $url): array
{
    $names = ['{key}' => 'api_?key|key|access_?key|auth_?key|token|api_?token|access_?token', '{to_plain}' => 'to|recipients?|phones?|phone_?number|mobiles?|msisdn|numbers?|contacts?|destination|dest|receiver', '{message}' => 'message|msg|text|content|sms|body', '{sender}' => 'from|sender|sender_?id|sender_?name|source|originator', '{key_id}' => 'client_?id|user|username', '{key_secret}' => 'client_?secret|pass|password|pwd'];
    [$start, $rest] = explode('?', explode('#', $url)[0], 2) + [1 => '']; $has = []; $found = ''; $parts = [];
    foreach ($rest === '' ? [] : explode('&', $rest) as $x) {
        [$k, $v] = explode('=', $x, 2) + [1 => '']; $v = rawurldecode($v); foreach ($names as $word => $list) { if (preg_match("/^($list)(\[\])?$/i", $k)) { if ($word === '{key}' && preg_match('/^[A-Za-z0-9_\-\.+\/=]{12,}$/', $v) && !preg_match('/your|x{4}/i', $v)) { $found = $v; } $has[$word] = true; $v = $word; break; } }
        $parts[] = $k . '=' . (preg_match('/^\{[a-z_]+\}$/', $v) ? $v : rawurlencode($v));
    }
    $base = $start . ($parts === [] ? '' : '?' . implode('&', $parts)); $host = strtolower((string) parse_url($start, PHP_URL_HOST)); $at = static fn(string $h): bool => $host === $h || str_ends_with($host, ".$h"); $inUrl = isset($has['{key}']) || isset($has['{key_secret}']) || str_contains($start, '{key}');
    $set = ['base' => $base, 'auth' => $inUrl ? 'none' : 'bearer', 'auth_header' => '', 'format' => 'json', 'sender' => '', 'body' => SMS_BODY]; foreach (OPEN_SETTINGS['sms'] as $k => $x) { $set[$k] ??= $x[2]; }
    if (isset($has['{to_plain}'], $has['{message}'])) { return [['format' => 'link', 'body' => ''] + $set, $found]; }
    if ($at('arkesel.com')) { return [['auth' => 'header', 'auth_header' => 'api-key', 'body' => '{"sender":"{sender}","message":"{message}","recipients":["{to_plain}"]}', 'ok_field' => 'status', 'ok_words' => 'success', 'id_field' => 'data.0.id'] + $set, $found]; }
    if ($at('mnotify.com')) { return [['base' => $inUrl ? $base : $base . ($parts === [] ? '?' : '&') . 'key={key}', 'auth' => 'none', 'body' => '{"recipient":["{to_local}"],"sender":"{sender}","message":"{message}","is_schedule":false,"schedule_date":""}', 'ok_field' => 'status', 'ok_words' => 'success', 'id_field' => 'summary._id'] + $set, $found]; }
    if ($at('hubtel.com')) { return [['base' => $start . '?clientid={key_id}&clientsecret={key_secret}&from={sender}&to={to_plain}&content={message}', 'auth' => 'none', 'format' => 'link', 'body' => '', 'id_field' => 'messageId'] + $set, $found]; }
    return [$set, $found];
}
/** Sends one SMS. Returns [accepted, provider message number, what the provider said, worth trying again]. */
function send_sms(array $i, string $to, string $text, string $id): array
{
    if ($i['unreadable']) { return [false, null, UNREADABLE, false]; } $s = $i['set']; [$head, $basic] = open_sign_in($i); $key = (string) ($i['secret']['secret'] ?? ''); $pair = explode(':', $key, 2) + [1 => '']; $words = static fn(array $v): array => array_combine(array_map(static fn($k) => '{' . $k . '}', array_keys($v)), array_map('rawurlencode', $v)); $v = ['key' => $key, 'key_id' => $pair[0], 'key_secret' => $pair[1], 'to' => $to, 'to_plain' => ltrim($to, '+'), 'to_local' => '0' . substr($to, 4), 'message' => $text, 'sender' => $s['sender'] ?? '', 'id' => $id]; $form = ($s['format'] ?? 'json') === 'form'; $link = ($s['format'] ?? 'json') === 'link'; $url = strtr((string) ($s['base'] ?? ''), $words($v));
    if ($link) { $body = null; } elseif ($form) { $body = strtr($s['body'], $words($v)); } else { $body = fill_json($s['body'], $v); }
    try { [$status, $got, $error, $sent] = http_call($link ? 'GET' : 'POST', $url, $head + ($link ? [] : ['Content-Type' => $form ? 'application/x-www-form-urlencoded' : 'application/json']) + ['Accept' => 'application/json'], $body, $basic); } catch (DomainException $e) { return [false, null, $e->getMessage(), false]; }
    $j = json_decode($got, true); // Some providers answer 200 and say inside that it failed.
    $bad = word_in(pick($j, 'status'), 'error,failed,failure,fail,false,unauthorized') || word_in(pick($j, 'success'), 'false') || (pick($j, 'error') ?? '') !== '';
    $ok = $status >= 200 && $status < 300 && (($s['ok_field'] ?? '') === '' ? !$bad : word_in(pick($j, $s['ok_field']), $s['ok_words'] ?? '')); $said = $error ?? ("Answer $status" . (is_array($j) ? ': ' . mb_substr((string) json_encode(safe_answer($j), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), 0, 300) : (trim(strip_tags($got)) === '' ? '' : ': ' . mb_substr((string) preg_replace(['/\s+/', '/\d{4,}(?=\d{3})/'], [' ', '***'], mb_convert_encoding(trim(strip_tags($got)), 'UTF-8', 'UTF-8')), 0, 120))));
    foreach ([$key, $pair[1]] as $x) { if (strlen($x) >= 6) { $said = str_replace([$x, rawurlencode($x)], '***', $said); } }
    // After a request that may have arrived, a second try could reach the customer twice, so only a clear refusal by a busy server is tried again.
    return [$ok, $ok ? pick($j, $s['id_field'] ?? '') : null, $said, !$ok && (!$sent || in_array($status, [429, 502, 503], true))];
}
// KUDIX:BLOCK PROVIDERS END

// KUDIX:BLOCK PAYMENTS START
// Payments through providers: start, send, check, post, take back.
//
//  * A payment is saved before the provider is asked, with its own reference, so it can never be lost or sent twice.
//  * Money enters the books only after KUDIX has fetched the result itself and the reference, amount and currency all match, or after a second person has seen a bank transfer in the bank.
//  * The status and the entry are saved together. A paid payment that cannot be posted, for example because the account was closed, stays visible until someone deals with it.
//  * Money sent out always needs a second person. For a savings withdrawal the amount is held on the account until the result is known.
//  * Take a lock in this order: payment, account or loan.

const PAYMENT_PURPOSES = ['savings_deposit' => 'Savings deposit', 'loan_repayment' => 'Loan repayment', 'savings_withdrawal' => 'Savings withdrawal', 'loan_disbursement' => 'Loan payout'];
const PAYMENT_STATES = ['initiated' => 'Not sent yet', 'pending' => 'Waiting for the provider', 'successful' => 'Paid', 'failed' => 'Failed', 'expired' => 'Expired', 'reversed' => 'Sent back', 'disputed' => 'Needs checking'];

/** Runs work in one transaction and returns the reason when it was refused. Nothing is saved then. */
function pay_tx(callable $work): ?string
{
    global $db; for ($try = 1; ; $try++) {
        $db->exec('SET TRANSACTION ISOLATION LEVEL READ COMMITTED'); $db->beginTransaction();
        try { $work(); $db->commit(); return null; } catch (DomainException $x) { $db->rollBack(); return $x->getMessage(); }
        catch (Throwable $x) { if ($db->inTransaction()) { $db->rollBack(); } if ($x instanceof PDOException && ($x->errorInfo[1] ?? 0) === 1213 && $try < 4) { usleep(random_int(20000, 90000)); continue; } throw $x; }
    }
}
/** Posts on behalf of the person who started the payment. The audit log shows that KUDIX did it by itself. */
function act_as(int $t, int $user, callable $work): mixed
{
    $was = [$GLOBALS['kudixAccount'] ?? null, $GLOBALS['kudixSystem'] ?? null]; $GLOBALS['kudixAccount'] = one('SELECT id, tenant_id, full_name FROM users WHERE tenant_id = ? AND id = ?', [$t, $user]); $GLOBALS['kudixSystem'] = [$t, 'Confirmed payment'];
    try { return $work(); } finally { [$GLOBALS['kudixAccount'], $GLOBALS['kudixSystem']] = $was; }
}
function payment_filter(string $scope): array { return $scope === 'own' ? ['p.initiated_by = ?', [(int) $GLOBALS['kudixAccount']['id']]] : branch_filter($scope, 'p.branch_id'); }
function lock_payment(int $t, int $id): array { $p = one('SELECT * FROM payment_transactions WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); need($p !== null, 'That payment was not found.'); return $p; }
/** A payment for this loan or account that is not finished yet. */
function open_payment(int $t, string $column, int $id, string $purpose): ?array { return one("SELECT * FROM payment_transactions WHERE tenant_id = ? AND $column = ? AND purpose = ? AND (status IN ('initiated','pending','disputed') OR (status = 'successful' AND posted_at IS NULL)) LIMIT 1", [$t, $id, $purpose]); }
function payment_step(int $t, array $p, string $status, string $source, mixed $said = null): void
{
    q('INSERT INTO payment_status_history (tenant_id, payment_transaction_id, old_status, new_status, source, provider_response) VALUES (?,?,?,?,?,?)', [$t, $p['id'], $p['status'] ?? null, $status, $source, $said === null ? null : json_encode(safe_answer($said), JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR)]);
}
function release_hold(int $t, array $p, string $as): void
{
    $h = one("SELECT * FROM savings_holds WHERE tenant_id = ? AND source_type = 'payment' AND source_reference = ? AND status = 'active' FOR UPDATE", [$t, $p['reference']]); if ($h === null) { return; }
    q('UPDATE savings_holds SET status = ?, released_by = ?, released_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND id = ?', [$as, $GLOBALS['kudixAccount']['id'] ?? null, $t, $h['id']]); q('UPDATE savings_accounts SET hold_amount = hold_amount - ? WHERE tenant_id = ? AND id = ?', [$h['amount'], $t, $h['savings_account_id']]);
}
/** What the borrower receives: the loan less the fees taken from it. */
function loan_net(array $l): string { return bcsub($l['principal_amount'], fees_total($l['terms'], 'deduct_at_disbursement'), 4); }

/** Saves a new payment. $r: integration, purpose, account, loan, amount, phone, network, bank_ref, signers. Call inside a transaction. Returns its ID. */
function create_payment(int $t, array $day, array $r): int
{
    $me = (int) $GLOBALS['kudixAccount']['id']; $out = in_array($r['purpose'], ['savings_withdrawal', 'loan_disbursement'], true); $i = integration($t, (int) $r['integration']); need(isset(PAYMENT_PURPOSES[$r['purpose']]), 'Choose what the payment is for.'); need($i !== null && isset(payment_routes($t, $out ? 'pay' : 'collect')[(int) $i['id']]), 'That payment route is not switched on.');
    $manual = $i['code'] === 'bank_manual'; $cur = $day['currency']; $amount = $r['amount']; $account = $loan = $hold = null; $signed = ''; $names = $i['label'];
    if (!$manual) { need(preg_match('/^\+233\d{9}$/', (string) $r['phone']) === 1, 'Enter a Ghana mobile number.'); need($i['code'] !== 'paystack' || isset(NETWORKS[$r['network']]), 'Choose the mobile network.'); need($i['code'] !== 'paystack' || bccomp($amount ?? '0', '1', 4) >= 0 || $r['purpose'] === 'loan_disbursement', 'The smallest payment here is ' . money('1', $cur) . '.'); }
    else { need($out || preg_match('/^[\w .\/-]{3,60}$/u', (string) $r['bank_ref']) === 1, 'Enter the bank\'s reference, as it appears on the statement.'); }
    if ($r['purpose'] !== 'loan_disbursement') { need($amount !== null && bccomp($amount, '0', 4) > 0, 'Enter an amount greater than zero.'); }
    if (str_starts_with($r['purpose'], 'savings')) {
        $a = lock_accounts($t, [(int) $r['account']])[(int) $r['account']]; $account = (int) $a['id']; $branch = (int) $a['branch_id']; $customer = (int) $a['customer_id']; $about = $a['account_number'] . ' ' . $a['account_name'];
        if ($out) {
            check_paying_out($t, $a, $amount, $day['business_date']); $signed = check_signers($t, $a, $r['signers'] ?? []); $hold = $amount; foreach (fees_due($t, (int) $a['savings_product_id'], 'withdrawal', $day['business_date'], $amount, (int) $day['currency_decimals']) as $f) { $hold = bcadd($hold, $f['amount'], 4); }
            need(bccomp(available($a), $hold, 4) >= 0, 'The available balance is ' . money(available($a), $cur) . (bccomp($hold, $amount, 4) > 0 ? '. This needs ' . money($hold, $cur) . ', including fees.' : '.'));
        } else { check_paying_in($t, $a, $amount); }
    } else {
        $l = lock_loan($t, (int) $r['loan']); $loan = (int) $l['id']; $branch = (int) $l['branch_id']; $customer = (int) $l['customer_id']; $about = 'loan ' . loan_label($l);
        if ($out) {
            need($l['status'] === 'pending_disbursement', 'This loan has already been paid out or cancelled.'); need(open_payment($t, 'loan_id', $loan, 'loan_disbursement') === null, 'A payout for this loan is already on its way.'); $gaps = disbursement_gaps($t, $l); need($gaps === [], implode(' ', $gaps)); $amount = loan_net($l); need(bccomp($amount, '0', 4) > 0, 'The fees are as large as the loan.');
            $app = one('SELECT created_by FROM loan_applications WHERE tenant_id = ? AND id = ?', [$t, $l['loan_application_id']]); $last = q("SELECT decided_by FROM loan_approvals WHERE tenant_id = ? AND loan_application_id = ? AND decision = 'approved' ORDER BY id DESC LIMIT 1", [$t, $l['loan_application_id']])->fetchColumn(); second_person($day, in_array($me, [(int) $app['created_by'], (int) $last], true) ? $me : 0, $l['principal_amount'], 'Someone other than the person who applied or approved must pay out the loan.');
        } else { need($l['status'] === 'written_off' || in_array($l['status'], LOAN_LIVE, true), 'This loan is ' . str_replace('_', ' ', $l['status']) . '.'); $most = $l['status'] === 'written_off' ? written_off_left($t, $loan) : loan_position($l, $day['business_date'])['total']; need(bccomp($amount, $most, 4) <= 0, 'The customer owes ' . money($most, $cur) . '. Enter that or less.'); }
    }
    need(!is_own_customer($t, $me, $customer), 'Staff cannot handle payments of their own. Ask a colleague.'); $ref = 'kp' . $t . '-' . tenant_number($t, 'payment', '') . '-' . bin2hex(random_bytes(4));
    try { q("INSERT INTO payment_transactions (tenant_id, branch_id, integration_id, reference, provider_reference, direction, purpose, customer_id, savings_account_id, loan_id, payer_account, currency, amount, initiated_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [$t, $branch, $i['id'], $ref, $manual ? ($out ? null : mb_strtoupper($r['bank_ref'])) : ($i['code'] === 'mtn_momo' ? uuid4() : null), $out ? 'payout' : 'collection', $r['purpose'], $customer, $account, $loan, $manual ? null : $r['phone'], $cur, $amount, $me]); }
    catch (PDOException $x) { if (is_duplicate($x)) { throw new DomainException('That bank reference was already used for another payment.'); } throw $x; }
    $id = (int) $GLOBALS['db']->lastInsertId(); payment_step($t, ['id' => $id], 'initiated', 'system', array_filter(['network' => $r['network'] ?? '', 'signed' => $signed]));
    if ($hold !== null) { q("INSERT INTO savings_holds (tenant_id, savings_account_id, amount, reason, source_type, source_reference, placed_by) VALUES (?,?,?, 'Payment on its way', 'payment', ?, ?)", [$t, $account, $hold, $ref, $me]); q('UPDATE savings_accounts SET hold_amount = hold_amount + ? WHERE tenant_id = ? AND id = ?', [$hold, $t, $account]); }
    audit('payment.started', 'success', ['branch_id' => $branch, 'target_type' => 'payment', 'target_id' => $id, 'after' => ['reference' => $ref, 'purpose' => $r['purpose'], 'amount' => $amount, 'route' => $names]]);
    if ($out) { request_approval($t, $branch, 'payment.payout', 'payment', $id, $amount, PAYMENT_PURPOSES[$r['purpose']] . ' of ' . money($amount, $cur) . ' by ' . $names . ', ' . $about, ['payment' => $id] + ($signed !== '' ? ['notes' => $signed] : [])); }
    elseif ($manual) { $p = lock_payment($t, $id); q("UPDATE payment_transactions SET status = 'pending' WHERE tenant_id = ? AND id = ?", [$t, $id]); payment_step($t, $p, 'pending', 'manual'); notify_holders($t, ['payments.reconcile'], $branch, 'Check a bank transfer', money($amount, $cur) . ' for ' . $about . ', bank reference ' . $r['bank_ref'], "payment.php?id=$id", $me); }
    return $id;
}
/** The words a provider call needs. */
function payment_words(int $t, array $p, array $i): array
{
    $c = one('SELECT display_name, email FROM customers WHERE tenant_id = ? AND id = ?', [$t, $p['customer_id']]); $n = q('SELECT provider_response FROM payment_status_history WHERE tenant_id = ? AND payment_transaction_id = ? ORDER BY id LIMIT 1', [$t, $p['id']])->fetchColumn(); $url = rtrim((string) $GLOBALS['config']['app_url'], '/');
    return ['reference' => $p['reference'], 'provider_reference' => $p['provider_reference'], 'amount' => $p['amount'], 'currency' => $p['currency'], 'phone' => $p['payer_account'], 'network' => (json_decode((string) $n, true) ?: [])['network'] ?? '', 'name' => $c['display_name'] ?? '', 'email' => (string) ($c['email'] ?? ''), 'direction' => $p['direction'], 'note' => PAYMENT_PURPOSES[$p['purpose']] . ' ' . $p['reference'], 'callback' => str_starts_with($url, 'https://') && isset($i['secret']['notice_key']) ? "$url/webhooks/payment.php/" . $i['secret']['notice_key'] : ''];
}
/** Sends a saved payment to its provider once. Never call this inside a transaction. Returns what to tell the user. */
function send_payment(int $t, int $id): array
{
    global $db; $p = null;
    $no = pay_tx(function () use ($t, $id, &$p): void {
        $p = lock_payment($t, $id); need($p['status'] === 'initiated', 'This payment was already sent.');
        if ($p['direction'] === 'payout') { $r = one("SELECT id FROM approval_requests WHERE tenant_id = ? AND action_code = 'payment.payout' AND subject_type = 'payment' AND subject_id = ? AND status = 'approved' FOR UPDATE", [$t, $id]); need($r !== null, 'A second person must approve this payment first.'); request_done($t, (int) $r['id']); }
        q("UPDATE payment_transactions SET status = 'pending', next_check_at = DATE_ADD(UTC_TIMESTAMP(), INTERVAL 1 MINUTE) WHERE tenant_id = ? AND id = ?", [$t, $id]); payment_step($t, $p, 'pending', 'system'); audit('payment.sent', 'success', ['branch_id' => $p['branch_id'], 'target_type' => 'payment', 'target_id' => $id]); $p['status'] = 'pending';
    }); if ($no !== null) { return answer('refused', $no); }
    $i = integration($t, (int) $p['integration_id'], true); if ($i['code'] === 'bank_manual') { q('UPDATE payment_transactions SET next_check_at = NULL WHERE tenant_id = ? AND id = ?', [$t, $id]); return answer('pending', 'Now make the transfer in your bank. Then someone else confirms it here.'); }
    $a = ask_provider($i, $p['direction'] === 'payout' ? 'pay' : 'collect', payment_words($t, $p, $i));
    pay_tx(function () use ($t, $id, $a): void {
        $p = lock_payment($t, $id); if ($p['status'] !== 'pending') { return; }
        if ($a['state'] === 'failed') { fail_payment($t, $p, 'failed', $a['message'], 'system', $a['raw']); return; }
        q('UPDATE payment_transactions SET provider_reference = COALESCE(provider_reference, ?), failure_reason = ? WHERE tenant_id = ? AND id = ?', [$a['provider_reference'] ?: null, $a['state'] === 'unknown' ? 'No clear answer yet: ' . $a['message'] : null, $t, $id]); payment_step($t, $p, 'pending', 'system', ['answer' => $a['state'], 'message' => $a['message'], 'next' => $a['next']]);
    }); return $a;
}
/** Ends a payment that did not go through and frees the held amount. */
function fail_payment(int $t, array $p, string $status, string $why, string $source, mixed $said = null): void
{
    q('UPDATE payment_transactions SET status = ?, failure_reason = ?, next_check_at = NULL WHERE tenant_id = ? AND id = ?', [$status, mb_substr($why, 0, 255) ?: null, $t, $p['id']]); payment_step($t, $p, $status, $source, $said); release_hold($t, $p, 'released'); audit('payment.' . $status, 'success', ['tenant_id' => $t, 'branch_id' => $p['branch_id'], 'target_type' => 'payment', 'target_id' => $p['id'], 'reason' => mb_substr($why, 0, 255) ?: null]);
    if ($p['initiated_by'] !== null) { notify_user($t, (int) $p['initiated_by'], 'Payment ' . ($status === 'expired' ? 'expired' : 'failed'), money($p['amount'], $p['currency']) . ', ' . PAYMENT_PURPOSES[$p['purpose']] . ($why !== '' ? '. ' . $why : ''), 'payment.php?id=' . $p['id']); }
    // An expired payment may still be settled at the provider, so the customer hears only of one that surely failed.
    if ($status === 'failed' && $p['customer_id'] !== null) { tell_customer($t, 'payment.failed', (int) $p['customer_id'], ['amount' => money($p['amount'], $p['currency']), 'reference' => $p['reference']], $p['reference']); }
}
/** Asks the provider for the result and acts on it. Never call this inside a transaction. Returns the status afterwards. */
function check_payment(int $t, int $id, string $source = 'status_check'): string
{
    $p = one('SELECT * FROM payment_transactions WHERE tenant_id = ? AND id = ?', [$t, $id]); if ($p === null) { return ''; } if ($p['status'] === 'successful' && $p['posted_at'] === null) { finish_payment($t, $id); return 'successful'; } if (!in_array($p['status'], ['pending', 'failed', 'expired', 'disputed'], true)) { return $p['status']; }
    $i = integration($t, (int) $p['integration_id'], true); if ($i['code'] === 'bank_manual') { return $p['status']; } $a = ask_provider($i, 'status', payment_words($t, $p, $i)); $paid = false;
    pay_tx(function () use ($t, $id, $a, $source, &$paid): void {
        $p = lock_payment($t, $id); if (!in_array($p['status'], ['pending', 'failed', 'expired', 'disputed'], true)) { return; } $age = time() - strtotime($p['created_at'] . ' UTC'); $out = $p['direction'] === 'payout'; $n = (int) $p['check_count'] + 1; q('UPDATE payment_transactions SET check_count = ? WHERE tenant_id = ? AND id = ?', [$n, $t, $id]);
        if ($a['state'] === 'successful') {
            $wrong = $a['reference'] !== $p['reference'] ? 'a different reference' : ($a['amount'] === null || bccomp($a['amount'], $p['amount'], 4) !== 0 ? 'a different amount' . ($a['amount'] === null ? '' : ', ' . money($a['amount'])) : (strtoupper((string) $a['currency']) !== $p['currency'] ? 'a different currency' : ''));
            if ($wrong === '' && $a['provider_reference'] !== null && one('SELECT id FROM payment_transactions WHERE tenant_id = ? AND integration_id = ? AND provider_reference = ? AND id <> ?', [$t, $p['integration_id'], $a['provider_reference'], $id]) !== null) { $wrong = 'a provider reference that belongs to another payment'; }
            if ($wrong !== '') { if ($p['status'] !== 'disputed') { q("UPDATE payment_transactions SET status = 'disputed', failure_reason = ?, next_check_at = NULL WHERE tenant_id = ? AND id = ?", ["The provider says paid, but with $wrong. Nothing was posted.", $t, $id]); payment_step($t, $p, 'disputed', $source, $a['raw']); audit('payment.disputed', 'success', ['tenant_id' => $t, 'branch_id' => $p['branch_id'], 'target_type' => 'payment', 'target_id' => $id, 'reason' => $wrong]); notify_holders($t, ['payments.reconcile'], (int) $p['branch_id'], 'A payment does not match', $p['reference'] . ': the provider gave ' . $wrong . '.', "payment.php?id=$id"); } return; }
            q("UPDATE payment_transactions SET status = 'successful', verified_at = UTC_TIMESTAMP(), provider_reference = COALESCE(?, provider_reference), provider_fee = ?, failure_reason = NULL, next_check_at = NULL WHERE tenant_id = ? AND id = ?", [$a['provider_reference'] ?: null, $a['fee'] ?? '0', $t, $id]); payment_step($t, $p, 'successful', $source, $a['raw']); audit('payment.confirmed', 'success', ['tenant_id' => $t, 'branch_id' => $p['branch_id'], 'target_type' => 'payment', 'target_id' => $id, 'after' => ['amount' => $p['amount'], 'fee' => $a['fee'], 'by' => $source]]); $paid = true; return;
        }
        if ($p['status'] !== 'pending') { return; }
        if ($a['state'] === 'failed' && ($a['raw'] !== null || $a['reference'] === $p['reference'])) { fail_payment($t, $p, 'failed', $a['message'], $source, $a['raw']); return; }
        if ($a['state'] === 'missing' && $n >= 3 && $age > ($out ? 3600 : 900)) { fail_payment($t, $p, 'failed', $a['message'], $source); return; } if (!$out && $age > 172800 && $a['state'] !== 'unknown') { fail_payment($t, $p, 'expired', 'The customer did not approve it within two days.', $source, $a['raw']); return; }
        $wait = [1, 1, 2, 5, 10, 20, 30][min($n, 7) - 1]; if ($age > 21600) { $wait = 120; } q('UPDATE payment_transactions SET next_check_at = DATE_ADD(UTC_TIMESTAMP(), INTERVAL ? MINUTE), failure_reason = ? WHERE tenant_id = ? AND id = ?', [$wait, $a['state'] === 'unknown' ? 'No clear answer yet: ' . $a['message'] : null, $t, $id]);
        if ($out && $age > 86400 && $n % 12 === 0) { notify_holders($t, ['payments.reconcile'], (int) $p['branch_id'], 'A payment out has no result', $p['reference'] . ' has waited more than a day. Ask the provider.', "payment.php?id=$id"); }
    });
    if ($paid) { finish_payment($t, $id); } return (string) q('SELECT status FROM payment_transactions WHERE tenant_id = ? AND id = ?', [$t, $id])->fetchColumn();
}
/** Posts a paid payment in the books. When it cannot be posted, the reason is kept and someone is told. */
function finish_payment(int $t, int $id): ?string
{
    $no = pay_tx(function () use ($t, $id): void { $p = lock_payment($t, $id); if ($p['posted_at'] !== null || $p['status'] !== 'successful') { return; } act_as($t, (int) $p['initiated_by'], static fn() => post_payment($t, $p)); }); if ($no === null) { return null; }
    pay_tx(function () use ($t, $id, $no): void { $p = lock_payment($t, $id); if ($p['posted_at'] !== null) { return; } if ($p['failure_reason'] === null) { notify_holders($t, ['payments.reconcile'], (int) $p['branch_id'], 'A paid payment is not in the books', $p['reference'] . ', ' . money($p['amount'], $p['currency']) . '. ' . $no, "payment.php?id=$id"); } q('UPDATE payment_transactions SET failure_reason = ? WHERE tenant_id = ? AND id = ?', [mb_substr($no, 0, 255), $t, $id]); }); return $no;
}
/** The ledger account that holds the money at a provider. */
function settlement_account(int $t, array $i, string $date, ?int $branch): int { return $i['settlement_gl_account_id'] !== null ? (int) $i['settlement_gl_account_id'] : gl_account($t, 'provider.settlement', $date, $branch); }
function post_payment(int $t, array $p): string
{
    $day = business_day($t); $i = integration($t, (int) $p['integration_id']); $date = $day['business_date']; $b = (int) $p['branch_id']; $c = (int) $p['customer_id']; $n = $p['amount']; $fee = $p['provider_fee']; $out = $p['direction'] === 'payout'; $manual = $i['code'] === 'bank_manual'; $move = $out ? '-' . bcadd($n, $fee, 4) : bcsub($n, $fee, 4);
    $lines = [[$b, settlement_account($t, $i, $date, $b), $move, $c, $manual ? null : 'provider', $manual ? null : (int) $i['id']]]; if (bccomp($fee, '0', 4) > 0) { $lines[] = [$b, gl_account($t, 'provider.charges', $date, $b), $fee, null, null, null]; } $note = mb_substr($i['label'] . ' ' . ($p['provider_reference'] ?? '') . ', ' . $p['reference'], 0, 400); $store = $manual ? 'bank' : 'mobile_money';
    $ok = $out ? one("SELECT id FROM approval_requests WHERE tenant_id = ? AND action_code = 'payment.payout' AND subject_type = 'payment' AND subject_id = ? AND status = 'executed' ORDER BY id DESC LIMIT 1", [$t, $p['id']]) : null; $by = $ok === null ? null : approver_of($t, (int) $ok['id']);
    if ($p['purpose'] === 'savings_deposit' || $p['purpose'] === 'savings_withdrawal') {
        if ($out) { release_hold($t, $p, 'consumed'); } $id = (int) $p['savings_account_id']; $accounts = lock_accounts($t, [$id]); $a = $accounts[$id]; $legs = [[$id, $out ? 'withdrawal' : 'deposit', $out ? 'debit' : 'credit', $n, null]];
        if ($out) { need(in_array($a['status'], ['active', 'dormant'], true), 'Account ' . $a['account_number'] . ' is ' . $a['status'] . '.'); foreach (fees_due($t, (int) $a['savings_product_id'], 'withdrawal', $date, $n, (int) $day['currency_decimals']) as $f) { $legs[] = [$id, 'fee', 'debit', $f['amount'], $f]; } } else { check_paying_in($t, $a, $n); }
        $ref = post_receipt($t, $day, $accounts, $legs, null, ['prefix' => $out ? 'MW' : 'MP', 'branch' => $b, 'notes' => $note, 'channel' => $store, 'approver' => $by, 'lines' => $lines]);
    } elseif ($p['purpose'] === 'loan_repayment') { $ref = post_repayment($t, $day, ['loan' => (int) $p['loan_id'], 'amount' => $n, 'method' => 'provider', 'store' => $store, 'lines' => $lines, 'note' => $note], null, $b, (int) $p['initiated_by'], null); }
    elseif ($p['purpose'] === 'loan_disbursement') { $ref = disburse_loan($t, $day, (int) $p['loan_id'], ['method' => 'provider', 'store' => $store, 'savings' => 0, 'note' => $note, 'first' => '', 'lines' => $lines, 'net' => $n], null, $b); }
    else { throw new DomainException('This kind of payment cannot be posted.'); }
    $j = (int) q("SELECT id FROM journal_entries WHERE tenant_id = ? AND source_reference = ? AND source_type IN ('savings','loan') ORDER BY id DESC LIMIT 1", [$t, $ref])->fetchColumn(); q('UPDATE payment_transactions SET journal_entry_id = ?, posted_at = UTC_TIMESTAMP(), failure_reason = NULL WHERE tenant_id = ? AND id = ?', [$j, $t, $p['id']]); audit('payment.posted', 'success', ['branch_id' => $b, 'target_type' => 'payment', 'target_id' => $p['id'], 'after' => ['receipt' => $ref, 'journal' => $j]]);
    if ($p['initiated_by'] !== null) { notify_user($t, (int) $p['initiated_by'], 'Payment received by KUDIX', PAYMENT_PURPOSES[$p['purpose']] . ' of ' . money($n, $p['currency']) . ', receipt ' . $ref, 'payment.php?id=' . $p['id']); } return $ref;
}
/** A second person saw the bank transfer in the bank. Call inside a transaction, then finish_payment(). */
function confirm_transfer(int $t, int $id, string $bankRef): void
{
    $p = lock_payment($t, $id); $i = integration($t, (int) $p['integration_id']); $me = (int) $GLOBALS['kudixAccount']['id']; need($i['code'] === 'bank_manual' && $p['status'] === 'pending', 'This payment is not waiting for you.'); need((int) $p['initiated_by'] !== $me, 'Someone other than the person who recorded it must confirm it.'); need(!is_own_customer($t, $me, (int) $p['customer_id']), 'Staff cannot handle payments of their own. Ask a colleague.'); $ref = $p['provider_reference'] ?? mb_strtoupper($bankRef); need(preg_match('/^[\w .\/-]{3,60}$/u', $ref) === 1, 'Enter the bank\'s reference, as it appears on the statement.');
    try { q("UPDATE payment_transactions SET status = 'successful', verified_at = UTC_TIMESTAMP(), provider_reference = ? WHERE tenant_id = ? AND id = ?", [$ref, $t, $id]); } catch (PDOException $x) { if (is_duplicate($x)) { throw new DomainException('That bank reference was already used for another payment.'); } throw $x; }
    payment_step($t, $p, 'successful', 'manual', ['confirmed_by' => $GLOBALS['kudixAccount']['full_name']]); audit('payment.confirmed', 'success', ['branch_id' => $p['branch_id'], 'target_type' => 'payment', 'target_id' => $id, 'after' => ['bank_reference' => $ref]]);
}
/** The receipt that a payment created. */
function payment_receipt(int $t, array $p): ?string { return $p['journal_entry_id'] === null ? null : (string) q('SELECT source_reference FROM journal_entries WHERE tenant_id = ? AND id = ?', [$t, $p['journal_entry_id']])->fetchColumn(); }
/** Takes a posted payment out of the books after the provider or bank sent the money back. */
function reverse_payment(int $t, array $day, int $id, string $why, int $maker, int $approver): string
{
    $p = lock_payment($t, $id); need($p['status'] === 'successful' && $p['posted_at'] !== null, 'This payment is not in the books.'); $ref = payment_receipt($t, $p); $GLOBALS['paymentReversal'] = true;
    try { $new = match ($p['purpose']) { 'loan_repayment' => reverse_repayment($t, $day, $ref, $why, $maker, $approver), 'loan_disbursement' => reverse_disbursement($t, $day, $ref, $why, $maker, $approver), default => reverse_receipt($t, $day, $ref, $why, $maker, $approver, true) }; } finally { $GLOBALS['paymentReversal'] = false; }
    q("UPDATE payment_transactions SET status = 'reversed', failure_reason = ? WHERE tenant_id = ? AND id = ?", [mb_substr($why, 0, 255), $t, $id]); payment_step($t, $p, 'reversed', 'manual'); audit('payment.reversed', 'success', ['branch_id' => $p['branch_id'], 'target_type' => 'payment', 'target_id' => $id, 'reason' => $why, 'after' => ['reversal' => $new]]); return $new;
}
/** What the ledger says a provider holds for the institution. */
function held_at_provider(int $t, int $integration): string { return bcadd((string) q("SELECT COALESCE(SUM(l.debit - l.credit),0) FROM journal_lines l JOIN journal_entries j ON j.tenant_id = l.tenant_id AND j.id = l.journal_entry_id AND j.status = 'posted' WHERE l.tenant_id = ? AND l.subledger_type = 'provider' AND l.subledger_id = ?", [$t, $integration])->fetchColumn(), '0', 4); }
/** Money moved from a provider to the bank ("in"), or from the bank to a provider to pay customers ("out"), with what the provider kept. */
function post_provider_move(int $t, array $day, array $x, int $maker, int $approver): string
{
    $i = integration($t, (int) $x['integration']); $bank = one("SELECT * FROM bank_accounts WHERE tenant_id = ? AND id = ? AND is_active = 1", [$t, $x['bank']]); need($i !== null && $bank !== null, 'That bank account or provider is no longer available.'); $date = $day['business_date']; $b = (int) q('SELECT id FROM branches WHERE tenant_id = ? ORDER BY is_head_office DESC, id LIMIT 1', [$t])->fetchColumn(); $in = $x['way'] === 'in'; $all = bcadd($x['amount'], $x['fee'], 4); $ref = tenant_number($t, 'provider_move', 'PS-');
    $j = post_journal($t, ['branch' => $b, 'date' => $date, 'currency' => $day['currency'], 'source' => 'provider_settlement', 'reference' => $ref, 'description' => $i['label'] . ($in ? ' to ' : ' from ') . $bank['bank_name'] . ', ' . $x['note'], 'maker' => $maker, 'approver' => $approver], [[$b, (int) $bank['gl_account_id'], $in ? $x['amount'] : '-' . $all, null, null, null], [$b, settlement_account($t, $i, $date, $b), $in ? '-' . $all : $x['amount'], null, 'provider', (int) $i['id']], [$b, gl_account($t, 'provider.charges', $date, $b), $x['fee'], null, null, null]]);
    audit('payment.settled', 'success', ['branch_id' => $b, 'target_type' => 'journal_entry', 'target_id' => $j, 'after' => ['reference' => $ref, 'amount' => $x['amount'], 'fee' => $x['fee'], 'way' => $x['way']]]); return $ref;
}
/** Payments whose result is due to be asked for. */
function due_payments(int $t, int $limit = 100): array { return array_map('intval', q("SELECT p.id FROM payment_transactions p WHERE p.tenant_id = ? AND ((p.status = 'pending' AND p.next_check_at <= UTC_TIMESTAMP()) OR (p.status = 'successful' AND p.posted_at IS NULL AND p.updated_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 30 MINUTE))) ORDER BY p.next_check_at LIMIT $limit", [$t])->fetchAll(PDO::FETCH_COLUMN)); }
// KUDIX:BLOCK PAYMENTS END

$me = require_login(); $scope = require_permission('approvals.view'); $t = (int) $me['tenant_id']; $set = one('SELECT * FROM tenant_settings WHERE tenant_id = ?', [$t]); $cur = $set['currency'];
$filter = $scope === 'own' ? ['r.requested_by = ?', [$me['id']]] : branch_filter($scope, 'r.branch_id'); [$w, $p] = $filter;
/** Why this person cannot decide a request, or null. */
$blocked = static fn(array $r): ?string => approval_block($t, $r);
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check(); $do = input('do', 10); $id = (int) input('row', 20); if ($do !== 'cancel' && !can('journals.approve') && !can('periods.close')) { require_permission('approvals.approve'); } require_writable_tenant(); $receipt = ''; $said = ''; $next = '';
    $ok = attempt(function () use ($do, $id, $t, $me, $w, $p, $blocked, &$receipt, &$said, &$next): void {
        $day = business_day($t); $r = one("SELECT r.* FROM approval_requests r WHERE r.tenant_id = ? AND r.id = ? AND $w FOR UPDATE", [$t, $id, ...$p]); need($r !== null, 'That request was not found.'); $x = json_decode((string) $r['payload'], true) ?: []; $b = (int) $r['branch_id']; $maker = (int) $r['requested_by']; $act = $r['action_code']; $why = input('comment', 500);
        // A refused new account never becomes usable.
        $drop = static function (string $event) use ($t, $act, $x, $id, $why, $day, $r): void { if ($r['subject_type'] === 'cash_transfer' && $act !== 'cash.transfer_reversal') { if ($event === 'rejected') { reject_transfer($t, (int) $r['subject_id'], $why); } else { stop_transfer($t, (int) $r['subject_id'], 'The request was cancelled by the person who asked'); } } if ($act === 'savings.open') { q("UPDATE savings_accounts SET status = 'closed', closed_on = ? WHERE tenant_id = ? AND id = ? AND status = 'pending'", [$day['business_date'], $t, $x['account']]); savings_event($t, (int) $x['account'], $event, 'pending', 'closed', $why ?: 'Request ' . $event, $id); } if ($act === 'fixed_deposit.open') { q("UPDATE fixed_deposits SET status = 'cancelled', closed_on = ? WHERE tenant_id = ? AND id = (SELECT subject_id FROM approval_requests WHERE tenant_id = ? AND id = ?) AND status = 'pending'", [$day['business_date'], $t, $t, $id]); } if ($act === 'expense.pay') { q("UPDATE expenses SET status = 'cancelled' WHERE tenant_id = ? AND id = ? AND status = 'pending_approval'", [$t, $x['expense']]); } if ($act === 'income.record') { q("UPDATE other_income SET status = 'cancelled' WHERE tenant_id = ? AND id = ? AND status = 'pending_approval'", [$t, $x['income']]); } if ($act === 'payment.payout') { fail_payment($t, lock_payment($t, (int) $x['payment']), 'failed', 'Not approved' . ($why !== '' ? ': ' . $why : ''), 'manual'); } if ($act === 'agent.open') { q("UPDATE agents SET status = 'terminated', user_id = NULL WHERE tenant_id = ? AND id = ? AND status = 'pending'", [$t, $x['agent']]); } if ($act === 'journal.post') { q("UPDATE journal_entries SET status = 'cancelled' WHERE tenant_id = ? AND id = ? AND status = 'pending_approval'", [$t, $x['journal']]); } if ($act === 'loan.restructure') { q("UPDATE loan_restructures SET status = 'rejected' WHERE tenant_id = ? AND id = ? AND status = 'pending'", [$t, $x['row']]); } };
        if ($do === 'cancel') { need($maker === (int) $me['id'], 'Only the person who asked can cancel.'); need($r['status'] === 'pending', 'This request is already ' . $r['status'] . '.'); q("UPDATE approval_requests SET status = 'cancelled' WHERE tenant_id = ? AND id = ?", [$t, $id]); $drop('cancelled'); audit('approval.cancelled', 'success', ['branch_id' => $b, 'target_type' => 'approval_request', 'target_id' => $id]); $said = 'Request cancelled.'; return; }
        need($r['status'] === 'pending', 'This request is already ' . $r['status'] . '.'); need(in_array($do, ['approve', 'reject'], true), 'Choose a decision.'); $stop = $blocked($r); need($stop === null, (string) $stop); need($do === 'approve' || $why !== '', 'Say why you reject this.'); $self = $maker === (int) $me['id'];
        if ($r['subject_type'] === 'savings_account') { $c = (int) q('SELECT customer_id FROM savings_accounts WHERE tenant_id = ? AND id = ?', [$t, $r['subject_id']])->fetchColumn(); need(!is_own_customer($t, (int) $me['id'], $c), 'You cannot decide a request about your own account.'); }
        if (in_array($r['subject_type'], ['susu_account', 'susu_collection', 'susu_payout'], true)) { $c = (int) q('SELECT customer_id FROM susu_accounts WHERE tenant_id = ? AND id = ' . ($r['subject_type'] === 'susu_account' ? '?' : '(SELECT susu_account_id FROM ' . $r['subject_type'] . 's WHERE tenant_id = susu_accounts.tenant_id AND id = ?)'), [$t, $r['subject_id']])->fetchColumn(); need(!is_own_customer($t, (int) $me['id'], $c), 'You cannot decide a request about your own account.'); }
        if ($r['subject_type'] === 'fixed_deposit') { need(!is_own_customer($t, (int) $me['id'], (int) q('SELECT customer_id FROM fixed_deposits WHERE tenant_id = ? AND id = ?', [$t, $r['subject_id']])->fetchColumn()), 'You cannot decide a request about your own deposit.'); }
        if ($r['subject_type'] === 'payment') { need(!is_own_customer($t, (int) $me['id'], (int) q('SELECT customer_id FROM payment_transactions WHERE tenant_id = ? AND id = ?', [$t, $r['subject_id']])->fetchColumn()), 'You cannot decide a request about your own payment.'); }
        if ($r['subject_type'] === 'agent') { need((int) q('SELECT COALESCE(user_id,0) FROM agents WHERE tenant_id = ? AND id = ?', [$t, $r['subject_id']])->fetchColumn() !== (int) $me['id'], 'You cannot decide a request about your own agency.'); }
        if (str_starts_with($act, 'loan.')) { $c = (int) q('SELECT customer_id FROM loans WHERE tenant_id = ? AND id = ' . ($r['subject_type'] === 'loan' ? '?' : '(SELECT loan_id FROM ' . ['loan_repayment' => 'loan_repayments', 'loan_disbursement' => 'loan_disbursements', 'loan_charge' => 'loan_charges'][$r['subject_type']] . ' WHERE tenant_id = loans.tenant_id AND id = ?)'), [$t, $r['subject_id']])->fetchColumn(); need(!is_own_customer($t, (int) $me['id'], $c), 'You cannot decide a request about your own loan.'); }
        if ($r['subject_type'] === 'collector_remittance') { need((int) q('SELECT collector_user_id FROM collector_remittances WHERE tenant_id = ? AND id = ?', [$t, $r['subject_id']])->fetchColumn() !== (int) $me['id'], 'You cannot decide a request about your own cash.'); }
        q('INSERT INTO approval_decisions (tenant_id, request_id, level_no, decision, decided_by, is_self_exception, comment) VALUES (?,?,?,?,?,?,?)', [$t, $id, $r['current_level'], $do === 'approve' ? 'approved' : 'rejected', $me['id'], $do === 'approve' && $self ? 1 : 0, $why ?: null]);
        if ($do === 'approve' && (int) $r['current_level'] < (int) $r['required_levels']) {
            q('UPDATE approval_requests SET current_level = current_level + 1 WHERE tenant_id = ? AND id = ?', [$t, $id]); $r['current_level']++; audit('approval.level_approved', 'success', ['branch_id' => $b, 'target_type' => 'approval_request', 'target_id' => $id, 'reason' => $why ?: null, 'after' => ['number' => $r['request_number'], 'action' => $act, 'amount' => $r['amount'], 'level' => $r['current_level'] - 1, 'of' => (int) $r['required_levels']]]);
            foreach (level_people($t, $r) as $u) { notify_user($t, $u, 'Approval needed: ' . (APPROVAL_ACTIONS[$act][0] ?? 'Request'), $r['summary'], 'approvals.php?id=' . $id); } $said = 'Approved. Approval ' . $r['current_level'] . ' of ' . $r['required_levels'] . ' is still needed.'; return;
        }
        q('UPDATE approval_requests SET status = ? WHERE tenant_id = ? AND id = ?', [$do === 'approve' ? 'approved' : 'rejected', $t, $id]); audit('approval.' . ($do === 'approve' ? 'approved' : 'rejected'), 'success', ['branch_id' => $b, 'target_type' => 'approval_request', 'target_id' => $id, 'reason' => $why ?: null, 'after' => ['number' => $r['request_number'], 'action' => $act, 'amount' => $r['amount'], 'own_request' => $self]]);
        notify_user($t, $maker, ($do === 'approve' ? 'Approved: ' : 'Rejected: ') . (APPROVAL_ACTIONS[$act][0] ?? 'Request'), $r['summary'] . ($why !== '' ? '. ' . $why : ''), 'approvals.php?id=' . $id);
        if ($do === 'reject') { $drop('rejected'); $said = 'Request rejected.'; return; } $said = 'Approved.';
        // The guaranteed fund goes back to the customer only when there is no loan to pay. Checked again when it is paid.
        if ($act === 'savings.withdrawal' && ($g = one('SELECT a.customer_id FROM savings_accounts a JOIN savings_products p ON p.tenant_id = a.tenant_id AND p.id = a.savings_product_id AND p.is_guarantee_fund = 1 WHERE a.tenant_id = ? AND a.id = ?', [$t, $r['subject_id']])) !== null) { $owes = gf_loan_left($t, (int) $g['customer_id']); need($owes === null, (string) $owes); $said = 'Approved. The officer can now pay the customer from the till, or the accountant from the vault.'; notify_holders($t, ['cash.transfer', 'savings_transactions.withdraw'], $b, 'A guaranteed fund withdrawal can be paid', $r['summary'], 'counter.php', $maker); return; }
        if ($act === 'savings.open') { $a = lock_accounts($t, [(int) $x['account']])[(int) $x['account']]; need($a['status'] === 'pending', 'This account is already ' . $a['status'] . '.'); need($a['customer']['status'] === 'active' && (!$day['require_kyc_approval'] || $a['customer']['kyc_status'] === 'approved'), 'The customer is not active or their KYC is no longer approved.'); request_done($t, $id); q("UPDATE savings_accounts SET status = 'active', opened_on = ? WHERE tenant_id = ? AND id = ?", [$day['business_date'], $t, $a['id']]); savings_event($t, (int) $a['id'], 'opened', 'pending', 'active', 'Account approved', $id); audit('savings_account.opened', 'success', ['branch_id' => $a['branch_id'], 'target_type' => 'savings_account', 'target_id' => $a['id']]); tell_customer($t, 'savings.opened', (int) $a['customer_id'], ['account' => $a['account_number'], 'product' => $a['product']['name']], $a['account_number']); $said = 'Approved. Account ' . $a['account_number'] . ' is open.'; }
        elseif (in_array($act, ['fixed_deposit.open', 'fixed_deposit.payout', 'fixed_deposit.break'], true)) { $r['status'] = 'approved'; if ($x['method'] === 'cash') { $said = $act === 'fixed_deposit.open' ? 'Approved. The teller now takes the cash.' : 'Approved. The teller now pays the customer.'; } else { $deposit = $act === 'fixed_deposit.open' ? start_deposit($t, $day, $r, null, $b) : pay_deposit($t, $day, $r, null, $b); $said = 'Approved and posted. Receipt ' . $deposit . '.'; } }
        elseif ($act === 'fixed_deposit.renew') { $r['status'] = 'approved'; $said = 'Approved. The deposit is renewed. Receipt ' . renew_deposit($t, $day, $r, $b) . '.'; }
        elseif ($act === 'fixed_deposit.reversal') { request_done($t, $id); $said = 'Approved. Reversed with receipt ' . reverse_deposit($t, $day, $x['ref'], $x['reason'], $maker, (int) $me['id']) . '.'; }
        elseif ($act === 'expense.pay') { need(q("UPDATE expenses SET status = 'approved', approved_by = ?, approved_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND id = ? AND status = 'pending_approval'", [$me['id'], $t, $x['expense']])->rowCount() === 1, 'This expense is no longer waiting.'); $said = 'Approved. It can now be paid.'; notify_holders($t, ['expenses.post'], $b, 'An expense can be paid', $r['summary'], 'expense.php?id=' . $x['expense']); }
        elseif ($act === 'expense.reversal') { request_done($t, $id); $said = 'Approved. Reversed as ' . reverse_expense($t, $day, (int) $x['expense'], $x['payment'], $x['reason'], $maker, (int) $me['id']) . '.'; }
        elseif ($act === 'income.record') { request_done($t, $id); $said = 'Approved. Income ' . post_income($t, $day, (int) $x['income'], (int) $me['id']) . ' is in the books.'; }
        elseif ($act === 'income.reversal') { request_done($t, $id); $said = 'Approved. Reversed as ' . reverse_income($t, $day, (int) $x['income'], $x['reason'], $maker, (int) $me['id']) . '.'; }
        elseif ($act === 'payment.payout') { $next = 'payment.php?id=' . (int) $x['payment']; $said = 'Approved. Now send it.'; }
        elseif ($act === 'payment.reversal') { request_done($t, $id); $receipt = reverse_payment($t, $day, (int) $x['payment'], $x['reason'], $maker, (int) $me['id']); }
        elseif ($act === 'payment.settlement') { request_done($t, $id); $said = 'Approved. Recorded as ' . post_provider_move($t, $day, $x, $maker, (int) $me['id']) . '.'; }
        elseif ($act === 'savings.interest') { request_done($t, $id); $receipt = correct_interest($t, $day, (int) $x['account'], $x['amount'], $x['reason'], $maker, (int) $me['id']); }
        elseif ($act === 'journal.post') { request_done($t, $id); $said = 'Approved. Entry ' . post_waiting($t, $day, (int) $x['journal'], (int) $me['id']) . ' is in the books.'; }
        elseif ($act === 'journal.reversal') { $j = one('SELECT * FROM journal_entries WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $x['journal']]); $no = reversal_block($t, $j); need($no === null, (string) $no); request_done($t, $id); $v = reverse_journal($t, (int) $j['id'], $day['business_date'], $j['reference'], $x['reason'], $maker, (int) $me['id']); audit('journal.reversed', 'success', ['branch_id' => $j['branch_id'], 'target_type' => 'journal_entry', 'target_id' => $j['id'], 'reason' => $x['reason'], 'after' => ['reversal' => $v]]); $said = 'Approved. Entry ' . $j['reference'] . ' is reversed.'; }
        elseif ($act === 'provision.run') { request_done($t, $id); $said = 'Approved. Provisions are posted as ' . post_provisions($t, $day, $x['total'], $maker, (int) $me['id']) . '.'; }
        elseif ($act === 'period.year_end') { request_done($t, $id); $said = 'Approved. The financial year is closed with entry ' . close_year($t, $day, (int) $x['period'], $maker, (int) $me['id']) . '.'; }
        elseif ($act === 'cash.collector_loss') { request_done($t, $id); $receipt = lose_collector_cash($t, $day, (int) $x['cash'], $r['amount'], $x['reason'], $maker, (int) $me['id'], $id); }
        elseif ($act === 'savings.transfer') { $receipt = post_movement($t, $day, $x, null, (int) $x['branch'], $maker, $id); }
        elseif ($act === 'savings.charge') {
            $accounts = lock_accounts($t, [(int) $x['account']]); $a = $accounts[(int) $x['account']]; need(in_array($a['status'], ['active', 'dormant'], true), 'This account is ' . $a['status'] . '.'); need(bccomp(bcsub($a['ledger_balance'], $a['hold_amount'], 4), $r['amount'], 4) >= 0, 'The account holds less than the charge.'); request_done($t, $id);
            $receipt = post_receipt($t, $day, $accounts, [[(int) $a['id'], 'fee', 'debit', $r['amount'], $x['fee']]], null, ['prefix' => 'FE', 'branch' => (int) $a['branch_id'], 'maker' => $maker, 'approver' => (int) $me['id'], 'notes' => $x['reason']]);
        } elseif ($act === 'savings.reversal') { request_done($t, $id); $agent = agent_behind($t, $x['ref']); $receipt = reverse_receipt($t, $day, $x['ref'], $x['reason'], $maker, (int) $me['id']); undo_agent($t, $day, $agent, $x['ref'], $receipt, $x['reason'], $maker, (int) $me['id']); }
        elseif ($act === 'savings.close') { if ($x['payout'] === 'cash') { $said = 'Approved. The teller now pays out the balance at the counter.'; } else { $r['status'] = 'approved'; $receipt = close_account($t, $day, $r, null, $b); $said = 'Approved. The account is closed.'; } }
        elseif ($act === 'susu.payout') { if ($x['method'] === 'cash') { $said = 'Approved. The officer can now pay the customer.'; } else { $receipt = post_payout($t, $day, $x, null, (int) $x['branch'], $maker, $id); } }
        elseif ($act === 'susu.collection_reversal') { request_done($t, $id); $agent = agent_behind($t, $x['ref']); $receipt = reverse_collection($t, $day, $x['ref'], $x['reason'], $maker, (int) $me['id']); undo_agent($t, $day, $agent, $x['ref'], $receipt, $x['reason'], $maker, (int) $me['id']); }
        elseif ($act === 'susu.payout_reversal') { request_done($t, $id); $receipt = reverse_payout($t, $day, $x['ref'], $x['reason'], $maker, (int) $me['id']); }
        elseif ($act === 'susu.remittance_reversal') { request_done($t, $id); $receipt = reverse_remittance($t, $day, $x['ref'], $x['reason'], $maker, (int) $me['id']); }
        elseif ($act === 'loan.repayment') { if ($x['method'] === 'cash') { $said = 'Approved. The officer can now take the cash.'; } else { $receipt = post_repayment($t, $day, $x, null, (int) $x['branch'], $maker, $id); } }
        elseif ($act === 'loan.gf_repayment') { need(($x['method'] ?? '') === 'gf', 'This request cannot be carried out.'); $receipt = post_repayment($t, $day, $x, null, (int) $x['branch'], $maker, $id); notify_holders($t, ['loans.approve'], (int) $x['branch'], 'The guaranteed fund paid a loan', 'Approved by ' . $GLOBALS['kudixAccount']['full_name'] . '. ' . (string) $r['summary'], 'loan_receipt.php?ref=' . rawurlencode($receipt), (int) $GLOBALS['kudixAccount']['id']); $said = 'Approved. The guaranteed fund paid the loan.'; }
        elseif ($act === 'loan.charge') { request_done($t, $id); $receipt = charge_loan($t, $day, (int) $x['loan'], $x['name'], $r['amount'], $maker, (int) $me['id']); }
        elseif ($act === 'loan.restructure') { request_done($t, $id); restructure_loan($t, $day, (int) $x['row'], (int) $me['id']); $said = 'Approved. The new schedule is in force.'; }
        elseif ($act === 'loan.write_off') { request_done($t, $id); $receipt = write_off_loan($t, $day, (int) $x['loan'], $x['reason'], $maker, (int) $me['id']); }
        elseif ($act === 'loan.repayment_reversal') { request_done($t, $id); $agent = agent_behind($t, $x['ref']); $receipt = reverse_repayment($t, $day, $x['ref'], $x['reason'], $maker, (int) $me['id']); undo_agent($t, $day, $agent, $x['ref'], $receipt, $x['reason'], $maker, (int) $me['id']); }
        elseif ($act === 'loan.disbursement_reversal') { request_done($t, $id); $receipt = reverse_disbursement($t, $day, $x['ref'], $x['reason'], $maker, (int) $me['id']); }
        elseif ($act === 'loan.charge_reversal') { request_done($t, $id); $receipt = reverse_charge($t, $day, $x['ref'], $x['reason'], $maker, (int) $me['id']); }
        elseif ($act === 'agent.open') {
            $g = one("SELECT * FROM agents WHERE tenant_id = ? AND id = ? AND status = 'pending' FOR UPDATE", [$t, $x['agent']]); need($g !== null, 'This agent has already been decided.'); request_done($t, $id); q("UPDATE agents SET status = 'active', approved_by = ?, approved_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND id = ?", [$me['id'], $t, $g['id']]);
            q('INSERT INTO agent_wallets (tenant_id, agent_id, currency, credit_limit, gl_account_id) VALUES (?,?,?,?,?)', [$t, $g['id'], $day['currency'], $x['credit_limit'], gl_account($t, 'agent.wallet', $day['business_date'], (int) $g['branch_id'])]); audit('agent.approved', 'success', ['branch_id' => $g['branch_id'], 'target_type' => 'agent', 'target_id' => $g['id'], 'after' => ['credit_limit' => $x['credit_limit']]]); $said = 'Approved. Agent ' . $g['agent_code'] . ' can pay money into their wallet and start.';
        } elseif ($act === 'agent.withdrawal') { $said = 'Approved. The agent now pays the customer.'; }
        elseif ($act === 'agent.settlement') { if ($x['method'] === 'cash') { $said = 'Approved. The teller now finishes it.'; } else { $receipt = settle_agent($t, $day, $x, null, $maker, $id); } }
        elseif ($act === 'agent.commission') { request_done($t, $id); $receipt = pay_commission($t, $day, (int) $x['agent'], $r['amount'], $maker, (int) $me['id']); }
        elseif ($act === 'agent.settlement_reversal') { request_done($t, $id); $receipt = reverse_settlement($t, $day, $x['ref'], $x['reason'], $maker, (int) $me['id']); }
        elseif ($act === 'cash.transfer_reversal') { request_done($t, $id); $said = 'Approved. The transfer is reversed with ' . reverse_transfer($t, $day, (int) $r['subject_id'], $x['reason'], $maker) . '.'; }
        elseif ($r['subject_type'] === 'cash_transfer') { request_done($t, $id); $said = approve_transfer($t, $day, (int) $r['subject_id']); }
        elseif (str_starts_with($act, 'cash.')) {
            need($act === 'cash.vault_in' && $x['kind'] === 'opening', 'This kind of request is no longer used. Reject it and ask again under Vault.'); $v = lock_cash($t, (int) $x['vault']); request_done($t, $id); $gl = gl_account($t, 'equity.opening_balance', $day['business_date'], (int) $v['branch_id']); $n = $r['amount'];
            $j = post_journal($t, ['branch' => (int) $v['branch_id'], 'date' => $day['business_date'], 'currency' => $day['currency'], 'source' => 'cash', 'reference' => $r['request_number'], 'description' => $r['summary'], 'maker' => $maker, 'approver' => (int) $me['id']], [[(int) $v['branch_id'], (int) $v['gl_account_id'], $n, null, 'cash_account', (int) $v['id']], [(int) $v['branch_id'], $gl, '-' . $n, null, null, null]]);
            move_cash($t, $v, null, 'in', $n, ['journal' => $j, 'date' => $day['business_date'], 'type' => 'opening', 'source' => 'approval_request', 'reference' => $r['request_number'], 'notes' => $x['reason'], 'maker' => $maker, 'approver' => (int) $me['id']]); $said = 'Approved. ' . $v['name'] . ' now holds ' . money($v['balance'], $day['currency']) . '.';
        } else { $said = 'Approved. The officer can now complete it at the counter.'; }
    });
    if ($ok) { flash('success', $said . ($receipt !== '' ? ' Receipt ' . $receipt . '.' : '')); redirect($next !== '' && can('payments.view') ? $next : 'approvals.php'); } redirect("approvals.php?id=$id");
}
$id = (int) input('id', 20, $_GET); $status = input('status', 12, $_GET); $all = ['pending' => 'Waiting', 'approved' => 'Approved, not used yet', 'executed' => 'Carried out', 'rejected' => 'Rejected', 'cancelled' => 'Cancelled', 'expired' => 'Expired']; if (!isset($all[$status])) { $status = 'pending'; } $find = input('q', 100, $_GET);
$sql = 'FROM approval_requests r JOIN users u ON u.tenant_id = r.tenant_id AND u.id = r.requested_by JOIN branches b ON b.tenant_id = r.tenant_id AND b.id = r.branch_id WHERE r.tenant_id = ? AND '; $name = static fn(string $c) => APPROVAL_ACTIONS[$c][0] ?? ucfirst(str_replace(['.', '_'], ' ', $c));
if ($id > 0) {
    $r = one("SELECT r.*, u.full_name, b.name AS branch $sql r.id = ? AND $w", [$t, $id, ...$p]); if ($r === null) { kudix_stop(404, 'Request not found', 'It does not exist, or belongs to a branch you cannot see.'); }
    $x = json_decode((string) $r['payload'], true) ?: []; $past = q('SELECT d.*, u.full_name FROM approval_decisions d JOIN users u ON u.tenant_id = d.tenant_id AND u.id = d.decided_by WHERE d.tenant_id = ? AND d.request_id = ? ORDER BY d.id', [$t, $id])->fetchAll(); $stop = $r['status'] === 'pending' ? $blocked($r) : null; $a = $r['subject_type'] === 'savings_account' ? one('SELECT a.*, c.display_name, c.customer_number, c.kyc_status, p.name AS product FROM savings_accounts a JOIN customers c ON c.tenant_id = a.tenant_id AND c.id = a.customer_id JOIN savings_products p ON p.tenant_id = a.tenant_id AND p.id = a.savings_product_id WHERE a.tenant_id = ? AND a.id = ?', [$t, $r['subject_id']]) : null; $row = '<input type="hidden" name="row" value="' . $id . '">';
    page_start($name($r['action_code']), $r['request_number'] . ', asked by ' . $r['full_name'] . ' on ' . local_time($r['created_at']) . '.');
    ?><section class="k-panel"><div class="k-panel-head"><h2><?= e($r['summary']) ?></h2><div><?= badge($r['status']) ?></div></div><dl class="k-facts"><?php if ($r['amount'] !== null && bccomp($r['amount'], '0', 4) > 0): ?><dt>Amount</dt><dd><strong><?= e(money($r['amount'], $cur)) ?></strong></dd><?php endif; ?><dt>Branch</dt><dd><?= e($r['branch']) ?></dd><?php if ($a !== null): ?><dt>Customer</dt><dd><?= who($a['customer_id'], $a['display_name'], $a['customer_number'] . ', KYC ' . $a['kyc_status']) ?></dd><dt>Account</dt><dd><?php if (can('savings_accounts.view')): ?><a href="savings_account.php?id=<?= $a['id'] ?>"><?= e($a['account_number']) ?></a><?php else: ?><?= e($a['account_number']) ?><?php endif; ?>, <?= e($a['product'] . ', ' . $a['status']) ?></dd><dt>Balance now</dt><dd><?= e(money($a['ledger_balance'], $cur)) ?></dd><?php endif; ?><?php if ($r['subject_type'] === 'agent' && ($s = one('SELECT g.*, w.balance FROM agents g LEFT JOIN agent_wallets w ON w.tenant_id = g.tenant_id AND w.agent_id = g.id WHERE g.tenant_id = ? AND g.id = ?', [$t, $r['subject_id']])) !== null): ?><dt>Agent</dt><dd><?php if (can('agents.view')): ?><a href="agent.php?id=<?= $s['id'] ?>"><?= e($s['agent_code'] . ' ' . $s['business_name']) ?></a><?php else: ?><?= e($s['agent_code'] . ' ' . $s['business_name']) ?><?php endif; ?>, <?= e($s['contact_name'] . ', ' . $s['phone']) ?></dd><dt>ID</dt><dd><?= e(ucfirst(str_replace('_', ' ', (string) $s['id_type'])) . ' ' . $s['id_number']) ?></dd><?php if ($s['balance'] !== null): ?><dt>Wallet now</dt><dd><?= e(money($s['balance'], $cur)) ?></dd><?php endif; ?><?php endif; ?><?php if ($r['subject_type'] === 'loan' && ($s = one('SELECT l.*, c.display_name, c.customer_number FROM loans l JOIN customers c ON c.tenant_id = l.tenant_id AND c.id = l.customer_id WHERE l.tenant_id = ? AND l.id = ?', [$t, $r['subject_id']])) !== null): ?><dt>Customer</dt><dd><?= who($s['customer_id'], $s['display_name'], $s['customer_number']) ?></dd><dt>Loan</dt><dd><?php if (can('loans.view')): ?><a href="loan.php?id=<?= $s['id'] ?>"><?= e($s['loan_number']) ?></a><?php else: ?><?= e($s['loan_number']) ?><?php endif; ?></dd><dt>Principal owed now</dt><dd><?= e(money($s['principal_outstanding'], $cur)) ?></dd><dt>Overdue now</dt><dd><?= e(money($s['arrears_amount'], $cur)) ?>, <?= (int) $s['days_overdue'] ?> days</dd><?php endif; ?><?php if ($r['subject_type'] === 'susu_account' && ($s = one('SELECT a.*, c.display_name, c.customer_number, p.name AS product FROM susu_accounts a JOIN customers c ON c.tenant_id = a.tenant_id AND c.id = a.customer_id JOIN susu_products p ON p.tenant_id = a.tenant_id AND p.id = a.susu_product_id WHERE a.tenant_id = ? AND a.id = ?', [$t, $r['subject_id']])) !== null): $g = susu_progress($t, $s, $set['business_date']); ?><dt>Customer</dt><dd><?= who($s['customer_id'], $s['display_name'], $s['customer_number']) ?></dd><dt>Susu account</dt><dd><?php if (can('susu_accounts.view')): ?><a href="susu_account.php?id=<?= $s['id'] ?>"><?= e($s['account_number']) ?></a><?php else: ?><?= e($s['account_number']) ?><?php endif; ?>, <?= e($s['product'] . ', ' . $s['status']) ?></dd><?php if ($r['status'] === 'pending' || $r['status'] === 'approved'): ?><dt>Cycle <?= (int) $s['cycle_no'] ?></dt><dd><?= $g['paid'] ?> of <?= $g['total'] ?> contributions paid, ends <?= e(show_date($s['cycle_end'])) ?></dd><dt>Balance now</dt><dd><?= e(money($s['balance'], $cur)) ?></dd><?php endif; ?><dt>Commission</dt><dd><?= e(money($x['commission'] ?? '0', $cur)) ?></dd><?php endif; ?><?php if ($r['subject_type'] === 'fixed_deposit' && ($s = one('SELECT d.*, c.display_name, c.customer_number FROM fixed_deposits d JOIN customers c ON c.tenant_id = d.tenant_id AND c.id = d.customer_id WHERE d.tenant_id = ? AND d.id = ?', [$t, $r['subject_id']])) !== null): $g = deposit_figures($s + ['terms' => json_decode($s['terms_snapshot'], true)], $set['business_date'], 2); ?><dt>Customer</dt><dd><?= who($s['customer_id'], $s['display_name'], $s['customer_number']) ?></dd><dt>Deposit</dt><dd><?php if (can('fixed_deposits.view')): ?><a href="fixed_deposit.php?id=<?= $s['id'] ?>"><?= e($s['deposit_number']) ?></a><?php else: ?><?= e($s['deposit_number']) ?><?php endif; ?>, <?= e(str_replace('_', ' ', $s['status'])) ?></dd><dt>Principal</dt><dd><?= e(money($s['principal'], $cur)) ?>, <?= (float) $s['interest_rate'] ?>% a year for <?= number_format((int) $s['term_days']) ?> days</dd><?php if ($r['action_code'] === 'fixed_deposit.break' && $s['status'] === 'active'): ?><dt>Interest paid</dt><dd><?= e(money($g['interest'], $cur)) ?></dd><dt>Interest given up</dt><dd><?= e(money($g['given_up'], $cur)) ?></dd><?php endif; ?><?php endif; ?><?php if ($r['subject_type'] === 'expense' && ($s = one('SELECT x.*, c.name AS category, v.name AS vendor FROM expenses x JOIN expense_categories c ON c.tenant_id = x.tenant_id AND c.id = x.expense_category_id LEFT JOIN vendors v ON v.tenant_id = x.tenant_id AND v.id = x.vendor_id WHERE x.tenant_id = ? AND x.id = ?', [$t, $r['subject_id']])) !== null): ?><dt>Expense</dt><dd><?php if (can('expenses.view')): ?><a href="expense.php?id=<?= $s['id'] ?>"><?= e($s['reference']) ?></a><?php else: ?><?= e($s['reference']) ?><?php endif; ?>, <?= e($s['category']) ?></dd><?php if ($s['vendor'] !== null): ?><dt>Supplier</dt><dd><?= e($s['vendor']) ?></dd><?php endif; ?><?php if (bccomp($s['tax_amount'], '0', 4) > 0): ?><dt>Tax withheld</dt><dd><?= e(money($s['tax_amount'], $cur)) ?></dd><?php endif; ?><dt>Bill or receipt</dt><dd><?php if ($s['receipt_path'] === null): ?>None attached<?php elseif (can('expenses.view')): ?><a href="download.php?type=expense_receipt&amp;id=<?= $s['id'] ?>">Open the file</a><?php else: ?>Attached<?php endif; ?></dd><?php endif; ?><?php if ($r['subject_type'] === 'payment' && ($s = one('SELECT p.*, c.display_name, c.customer_number, i.label FROM payment_transactions p JOIN customers c ON c.tenant_id = p.tenant_id AND c.id = p.customer_id JOIN tenant_integrations i ON i.tenant_id = p.tenant_id AND i.id = p.integration_id WHERE p.tenant_id = ? AND p.id = ?', [$t, $r['subject_id']])) !== null): ?><dt>Customer</dt><dd><?= who($s['customer_id'], $s['display_name'], $s['customer_number']) ?></dd><dt>Payment</dt><dd><?php if (can('payments.view')): ?><a href="payment.php?id=<?= $s['id'] ?>"><?= e($s['reference']) ?></a><?php else: ?><?= e($s['reference']) ?><?php endif; ?>, <?= e($s['label'] . ($s['payer_account'] !== null ? ', ' . $s['payer_account'] : '')) ?></dd><?php endif; ?><?php if ($r['subject_type'] === 'cash_transfer'): ?><dt>Cash transfer</dt><dd><a href="cash_transfer.php?id=<?= (int) $r['subject_id'] ?>">See the transfer and what it changes</a></dd><?php endif; ?><?php if ((int) $r['required_levels'] > 1 && $r['status'] === 'pending'): ?><dt>Approval</dt><dd><?= (int) $r['current_level'] ?> of <?= (int) $r['required_levels'] ?></dd><?php endif; ?><?php if (!empty($x['reason'])): ?><dt>Reason</dt><dd><?= e($x['reason']) ?></dd><?php endif; ?><?php if (!empty($x['notes'])): ?><dt>Note</dt><dd><?= e($x['notes']) ?></dd><?php endif; ?><?php if (!empty($x['ref'])): ?><dt>Receipt</dt><dd><a href="<?= str_starts_with($r['action_code'], 'susu.') ? 'susu_' : (str_starts_with($r['action_code'], 'loan.') ? 'loan_' : (str_starts_with($r['action_code'], 'agent.') ? 'agent_' : (str_starts_with($r['action_code'], 'fixed_deposit.') ? 'deposit_' : ''))) ?>receipt.php?ref=<?= e($x['ref']) ?>"><?= e($x['ref']) ?></a></dd><?php endif; ?></dl></section>
    <?php if ($r['subject_type'] === 'journal_entry' && ($s = one('SELECT * FROM journal_entries WHERE tenant_id = ? AND id = ?', [$t, $r['subject_id']])) !== null): ?><section class="k-panel"><h2><?= $r['action_code'] === 'journal.reversal' ? 'Entry to reverse' : 'Entry' ?></h2><dl class="k-facts mb-3"><dt>Number</dt><dd><?php if (can('journals.view')): ?><a href="journal.php?id=<?= $s['id'] ?>"><?= e($s['reference']) ?></a><?php else: ?><?= e($s['reference']) ?><?php endif; ?></dd><dt>Kind</dt><dd><?= e(ENTRY_TYPES[$s['entry_type']]) ?></dd><dt>Date</dt><dd><?= e(show_date($s['entry_date'])) ?></dd><dt>Description</dt><dd><?= e($s['description']) ?></dd></dl><?= journal_table($t, (int) $s['id']) ?></section><?php endif; ?>
    <?php if ($r['action_code'] === 'provision.run' && can('journals.view')): ?><p><a href="loan_provisions.php">See the loans and their classes</a></p><?php endif; ?><?php if ($r['action_code'] === 'period.year_end' && can('periods.view')): ?><p><a href="periods.php?id=<?= (int) $r['subject_id'] ?>">See the period and its checks</a></p><?php endif; ?>
    <?php foreach ($past as $d): ?><section class="k-panel"><h2><?= ucfirst($d['decision']) ?></h2><p class="mb-0"><?= e($d['full_name'] . ', ' . local_time($d['created_at'])) ?><?= $d['is_self_exception'] ? '. The same person asked and approved.' : '' ?><?= $d['comment'] !== null ? '<br>' . e($d['comment']) : '' ?></p></section><?php endforeach; ?>
    <?php if ($r['status'] === 'pending' && $me['tenant_status'] !== 'read_only'): ?><section class="k-panel"><h2>Decision</h2><?php if ($stop !== null): ?><p><?= e($stop) ?></p><p class="mb-0"><?= approval_step($t, $r) ?></p><?php else: ?><form method="post"><?= csrf_field() . $row . field('comment', 'Comment', '', 'text', ['maxlength' => 500], 'Needed when you reject') ?><div class="k-actions"><button class="btn btn-primary" name="do" value="approve">Approve</button><button class="btn btn-outline-danger" name="do" value="reject">Reject</button></div></form><?php endif; ?><?php if ((int) $r['requested_by'] === (int) $me['id']): ?><div class="mt-3"><?= post_form('cancel', $row, 'Cancel my request', 'Cancel this request?', 'btn-outline-secondary') ?></div><?php endif; ?></section><?php endif; ?><p><a href="approvals.php">Back to approvals</a></p><?php
    page_end(); exit;
}
if ($find !== '') { $like = '%' . str_replace(' ', '%', addcslashes($find, '%_\\')) . '%'; $w .= ' AND (r.request_number LIKE ? OR r.summary LIKE ? OR u.full_name LIKE ?)'; array_push($p, $like, $like, $like); }
$total = (int) q("SELECT COUNT(*) $sql r.status = ? AND $w", [$t, $status, ...$p])->fetchColumn(); [$page, $pages, $limit] = paging($total); $about = "(CASE r.subject_type WHEN 'savings_account' THEN (SELECT z.customer_id FROM savings_accounts z WHERE z.tenant_id = r.tenant_id AND z.id = r.subject_id) WHEN 'savings_receipt' THEN (SELECT z.customer_id FROM savings_transactions x JOIN savings_accounts z ON z.tenant_id = x.tenant_id AND z.id = x.savings_account_id WHERE x.tenant_id = r.tenant_id AND x.id = r.subject_id) WHEN 'susu_account' THEN (SELECT z.customer_id FROM susu_accounts z WHERE z.tenant_id = r.tenant_id AND z.id = r.subject_id) WHEN 'susu_collection' THEN (SELECT z.customer_id FROM susu_collections x JOIN susu_accounts z ON z.tenant_id = x.tenant_id AND z.id = x.susu_account_id WHERE x.tenant_id = r.tenant_id AND x.id = r.subject_id) WHEN 'susu_payout' THEN (SELECT z.customer_id FROM susu_payouts x JOIN susu_accounts z ON z.tenant_id = x.tenant_id AND z.id = x.susu_account_id WHERE x.tenant_id = r.tenant_id AND x.id = r.subject_id) WHEN 'loan_repayment' THEN (SELECT z.customer_id FROM loan_repayments x JOIN loans z ON z.tenant_id = x.tenant_id AND z.id = x.loan_id WHERE x.tenant_id = r.tenant_id AND x.id = r.subject_id) WHEN 'loan_disbursement' THEN (SELECT z.customer_id FROM loan_disbursements x JOIN loans z ON z.tenant_id = x.tenant_id AND z.id = x.loan_id WHERE x.tenant_id = r.tenant_id AND x.id = r.subject_id) WHEN 'loan_charge' THEN (SELECT z.customer_id FROM loan_charges x JOIN loans z ON z.tenant_id = x.tenant_id AND z.id = x.loan_id WHERE x.tenant_id = r.tenant_id AND x.id = r.subject_id) WHEN 'payment' THEN (SELECT z.customer_id FROM payment_transactions z WHERE z.tenant_id = r.tenant_id AND z.id = r.subject_id) WHEN 'fixed_deposit' THEN (SELECT z.customer_id FROM fixed_deposits z WHERE z.tenant_id = r.tenant_id AND z.id = r.subject_id) WHEN 'loan' THEN (SELECT z.customer_id FROM loans z WHERE z.tenant_id = r.tenant_id AND z.id = r.subject_id) END)"; $rows = q("SELECT r.*, u.full_name, b.name AS branch, $about AS customer_id $sql r.status = ? AND $w ORDER BY r.id " . ($status === 'pending' ? 'ASC' : 'DESC') . $limit, [$t, $status, ...$p])->fetchAll();
$ids = array_values(array_unique(array_map('intval', array_filter(array_column($rows, 'customer_id'))))); $names = $ids === [] ? [] : array_column(q('SELECT id, display_name FROM customers WHERE tenant_id = ? AND id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')', [$t, ...$ids])->fetchAll(), 'display_name', 'id');
page_start('Approvals', $scope === 'own' ? 'Requests you made.' : 'One person asks, another decides.');
$loans = $status === 'pending' && $find === '' ? loans_to_decide($t) : [];
?>
<?php if ($loans !== []): ?><section class="k-panel k-panel-note" data-live="loans"><h2>Loan applications to approve</h2><ul class="k-rows"><?php foreach ($loans as $r) { echo loan_to_decide($r, $cur); } ?></ul></section><?php endif; ?>
<nav class="k-tabs" aria-label="Status"><?php foreach ($all as $k => $l): ?><a href="approvals.php?status=<?= $k ?>"<?= $k === $status ? ' aria-current="page"' : '' ?>><?= e($l) ?></a><?php endforeach; ?></nav>
<form class="k-seek k-seek-page" role="search" method="get"><i class="fa-solid fa-magnifying-glass" aria-hidden="true"></i><input type="hidden" name="status" value="<?= e($status) ?>"><input type="search" name="q" value="<?= e($find) ?>" maxlength="100" placeholder="Request, customer, account or person" aria-label="Request, customer, account or person"><button class="btn btn-outline-primary">Search</button><?php if ($find !== ''): ?><a class="btn btn-link" href="approvals.php?status=<?= e($status) ?>">Clear</a><?php endif; ?></form>
<section class="k-panel" data-live="list"><?php if ($rows === []): ?><p class="k-empty"><?= $find !== '' ? 'No request matches.' : ($status === 'pending' ? ($loans === [] ? 'Nothing is waiting for approval.' : 'No other request is waiting.') : 'Nothing here.') ?></p><?php else: ?><div class="table-responsive"><table class="table"><thead><tr><th>Request</th><th>Details</th><th>Asked by</th><th>Branch</th><th class="k-num">Amount (<?= e($cur) ?>)</th><?php if ($status === 'pending'): ?><th></th><?php endif; ?></tr></thead><tbody><?php foreach ($rows as $r): ?><tr><td><a href="approvals.php?id=<?= $r['id'] ?>"><?= e($name($r['action_code'])) ?></a><br><small><?= e($r['request_number']) ?></small></td><td><?php if ($r['customer_id'] !== null): ?><span class="k-who"><?= customer_face($r['customer_id'], $names[$r['customer_id']] ?? '') ?><span><?= e($r['summary']) ?></span></span><?php else: ?><?= e($r['summary']) ?><?php endif; ?></td><td class="k-keep"><?= e($r['full_name']) ?><br><small><?= e(local_time($r['created_at'])) ?></small></td><td class="k-keep"><?= e($r['branch']) ?></td><td class="k-num"><?= $r['amount'] === null || bccomp($r['amount'], '0', 4) === 0 ? '-' : e(money($r['amount'])) ?></td><?php if ($status === 'pending'): ?><td><?= approval_step($t, $r) ?></td><?php endif; ?></tr><?php endforeach; ?></tbody></table></div><?= pager($page, $pages, ['status' => $status, 'q' => $find]) ?><?php endif; ?></section>
<?php
page_end();

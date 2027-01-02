<?php
declare(strict_types=1);
/**
 * KUDIX MICRO BANKING: tenant/roles.php
 * Roles and their permissions: list, create, edit and switch off.
 * Permission: roles.view, .create, .edit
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

// KUDIX:BLOCK INSTITUTION START
// Emails from KUDIX to an institution, at the address in its record.
//
//  * An email is written in the same transaction as the event, so it exists only when the event was saved. The messages job sends it.
//  * It never holds a password, a code, a link that lets someone sign in, or a record of a customer.
//  * The dedupe key makes a repeated event write its email once.

// Groups that the platform team can switch off under Emails to institutions.
const INSTITUTION_GROUPS = ['plan' => 'Plan, invoices and payments', 'account' => 'The account: opened, changed, suspended or archived', 'support' => 'Support tickets and support access', 'news' => 'Announcements', 'staff' => 'Changes to staff, roles and connections inside the institution'];
// Event => [group, subject, text]. Every text may also use {name} and {code}.
const INSTITUTION_EVENTS = [
    'account.created' => ['account', 'Welcome to KUDIX', "{name} now has an account in KUDIX MICRO BANKING.\n\nInstitution code: {code}\nPlan: {plan}\nAdministrator: {admin}\n\n{period}The administrator chooses a password from an invitation link and can then sign in."],
    'account.updated' => ['account', 'Your institution details were changed', "KUDIX changed these details of your institution: {what}."],
    'account.refused' => ['account', 'A change you asked for was not approved', "KUDIX did not approve this change to your institution: {what}.\n\nReason: {reason}"],
    'account.email' => ['account', 'Your KUDIX email address was changed', "Emails from KUDIX about {name} now go to {email}. This address no longer receives them."],
    'account.invited' => ['account', 'New invitation for an administrator', "KUDIX made a new invitation link for {admin}, an administrator of your institution. Older links no longer work."],
    'account.suspend' => ['account', 'Your KUDIX account is suspended', "KUDIX suspended the account of your institution. Nobody can sign in until it is active again. All records are kept.\n\nReason: {reason}"],
    'account.reactivate' => ['account', 'Your KUDIX account is active again', "The account of your institution was reactivated. Staff can sign in again.\n\nNote: {reason}"],
    'account.archive' => ['account', 'Your KUDIX account is archived', "The account of your institution was closed and archived. Nobody can sign in. The records are kept.\n\nReason: {reason}"],
    'account.restore' => ['account', 'Your KUDIX account was restored', "The account of your institution was taken out of the archive. It stays suspended until KUDIX reactivates it.\n\nNote: {reason}"],
    'plan.changed' => ['plan', 'Your KUDIX plan was changed', "Your plan is now {plan}, {price} {cycle}. Its limits apply from today and its price from the next invoice.\n\nThe plan before was {old}."],
    'plan.invoice' => ['plan', 'KUDIX invoice {number}', "Invoice {number} is ready.\n\nAmount: {amount}\nPeriod: {from} to {to}\nDue on: {due}{how}"],
    'plan.void' => ['plan', 'KUDIX invoice {number} was cancelled', "Invoice {number} was cancelled. Nothing has to be paid on it."],
    'plan.paid' => ['plan', 'Payment received for invoice {number}', "Thank you. We recorded your payment.\n\nInvoice: {number}\nAmount: {amount}\nPaid on: {paid}\nReference: {reference}\n\n{left}"],
    'plan.reversed' => ['plan', 'A payment on invoice {number} was reversed', "The payment of {amount} on invoice {number} was reversed. Still to pay: {left}.\n\nReason: {reason}"],
    'plan.ending' => ['plan', 'Your KUDIX subscription ends on {end}', "{which} ends on {end}. Please pay the invoice before then, so that work can go on without a break."],
    'plan.grace' => ['plan', 'Your KUDIX subscription is unpaid', "Your subscription ended on {end} and is unpaid. You can go on working until {last}. After that, records can be read but nothing new can be entered."],
    'plan.read_only' => ['plan', 'Your KUDIX account is now read-only', "Your subscription ended on {end} and the extra days are over. Records can be read, but nothing new can be entered. Paying the invoice restores full access at once."],
    'plan.cancelled' => ['plan', 'Your KUDIX subscription will end', "Your subscription was cancelled. You can use KUDIX until {end}. After that, records can be read but nothing new can be entered.\n\nReason: {reason}"],
    'plan.resumed' => ['plan', 'Your KUDIX subscription continues', "The cancellation of your subscription was taken back. It renews as before. The current period ends on {end}."],
    'plan.ended' => ['plan', 'Your KUDIX subscription has ended', "Your subscription ended on {end}, as it was cancelled. Records can be read, but nothing new can be entered."],
    'support.reply' => ['support', 'KUDIX answered ticket {ticket}', "There is a new answer to your ticket {ticket}, {subject}. Its status is {status}.\n\nRead and answer it in KUDIX under Support."],
    'support.status' => ['support', 'Ticket {ticket} is {status}', "Your ticket {ticket}, {subject}, is now {status}."],
    'support.asked' => ['support', 'KUDIX asks to look at your records', "{who} of KUDIX asks for read-only access to your records for {hours}.\n\nWhat they want to see: {areas}\nReason: {reason}\n\nNothing is open yet. Your administrator can approve or refuse it in KUDIX under Support."],
    'support.approve' => ['support', 'Support access was approved', "{who} approved read-only access to your records for the KUDIX team, for {hours}. It ends by itself. You can end it earlier in KUDIX under Support."],
    'support.deny' => ['support', 'Support access was refused', "{who} refused the request of the KUDIX team to see your records. Nothing was opened."],
    'support.end' => ['support', 'Support access has ended', "The KUDIX team can no longer see your records. {who} ended the access."],
    'support.expired' => ['support', 'Support access has ended', "The time for support access is over. The KUDIX team can no longer see your records."],
    'news.announcement' => ['news', '{title}', '{text}'],
    'staff.changed' => ['staff', 'Staff of your institution: a change', "{who} {what}."],
    'staff.connection' => ['staff', 'A connection of your institution was changed', "{who} {what}."],
];

/**
 * Queues an email to the institution. $to is only for another address than the one in its record, and $due for a later time (UTC).
 * Returns false when the group is switched off, there is no address, or the same email was queued before.
 */
function tell_institution(int $t, string $event, array $vars = [], ?string $key = null, ?string $to = null, ?string $due = null): bool
{
    static $off = null; $off ??= explode(',', (string) q("SELECT setting_value FROM platform_settings WHERE setting_key = 'institution_emails_off'")->fetchColumn());
    [$group, $subject, $text] = INSTITUTION_EVENTS[$event]; if (in_array($group, $off, true)) { return false; }
    $n = one('SELECT code, name, email FROM tenants WHERE id = ?', [$t]); $to ??= (string) ($n['email'] ?? ''); if (filter_var($to, FILTER_VALIDATE_EMAIL) === false) { return false; }
    $r = []; foreach ($vars + ['name' => $n['name'], 'code' => $n['code']] as $k => $v) { $r['{' . $k . '}'] = trim((string) $v, "\r\0"); }
    $body = "Dear {$n['name']},\n\n" . trim(strtr($text, $r)) . ($event === 'news.announcement' ? '' : "\n\nIf you did not expect this, contact KUDIX.") . "\n\nKUDIX MICRO BANKING\n" . rtrim((string) $GLOBALS['config']['app_url'], '/') . "/tenant/login.php\nInstitution code: {$n['code']}\n\nThis email went to the address in your institution's record.";
    try { return q('INSERT INTO institution_emails (tenant_id, event_code, recipient, subject, body, due_at, next_attempt_at, dedupe_key) VALUES (?,?,?,?,?, COALESCE(?, UTC_TIMESTAMP()), COALESCE(?, UTC_TIMESTAMP()), ?) ON DUPLICATE KEY UPDATE id = id', [$t, $event, $to, mb_substr(trim(preg_replace('/\s+/', ' ', strtr($subject, $r))), 0, 190), $body, $due, $due, $key === null ? null : substr("$event:$key", 0, 120)])->rowCount() === 1; }
    // The table came with schema 1.2.0. Until the database is upgraded, the work itself must go on.
    catch (PDOException $x) { if ($x->getCode() !== '42S02') { throw $x; } kudix_log('warning', "No email about $event: the database must be upgraded to 1.2.0"); return false; }
}
/** A date in words for an email, the same for every institution. */
function long_date(?string $d): string { return $d === null || $d === '' ? '-' : (new DateTimeImmutable($d))->format('j F Y'); }
/** Tells an institution what one of its own people changed in access or connections. */
function tell_own(int $t, string $event, string $what): void { tell_institution($t, $event, ['who' => $GLOBALS['kudixAccount']['full_name'] ?? 'KUDIX', 'what' => $what]); }
// KUDIX:BLOCK INSTITUTION END

// KUDIX:BLOCK BILLING START
// Subscription rules. KUDIX billing is separate from every tenant's banking ledger.
//
//  * An invoice covers the period after the current one and is due when that period starts.
//  * Paying it in full extends access to the end of the invoiced period.
//  * Unpaid at period end: grace for the plan's grace days, then read-only. Nothing is deleted.
//  * Renewing after expiry starts a new period on the renewal date.
//  * A plan change applies its limits at once and its price from the next invoice. No part-period
//    charge or refund is calculated.
//  * A manual suspension is never lifted by a payment.

const PLAN_QUANTITIES = ['branches' => 'Branches', 'users' => 'Staff accounts', 'customers' => 'Customers', 'storage_mb' => 'Document storage (MB)'];
const PLAN_MODULES = ['savings' => 'Savings', 'susu' => 'Susu collection', 'loans' => 'Loans', 'tellers' => 'Teller and cash', 'accounting' => 'Accounting', 'fixed_deposits' => 'Fixed deposits', 'expenses' => 'Expenses', 'payments' => 'Payment integrations'];

function setting(string $key, string $default = ''): string
{
    $v = q('SELECT setting_value FROM platform_settings WHERE setting_key = ?', [$key])->fetchColumn();
    return $v === false || $v === null || $v === '' ? $default : (string) $v;
}
function platform_today(): string { return (new DateTimeImmutable('now', new DateTimeZone(setting('default_timezone', 'Africa/Accra'))))->format('Y-m-d'); }
function shift_days(string $date, int $days): string { return (new DateTimeImmutable($date))->modify(($days >= 0 ? '+' : '') . $days . ' days')->format('Y-m-d'); }
/** Last day of a period. Month ends are kept inside the target month. */
function period_end(string $start, string $cycle): string
{
    $s = new DateTimeImmutable($start); $target = $s->modify('first day of this month')->modify($cycle === 'annual' ? '+12 months' : '+1 month');
    return $target->setDate((int) $target->format('Y'), (int) $target->format('n'), min((int) $s->format('j'), (int) $target->format('t')))->modify('-1 day')->format('Y-m-d');
}
/** Next number in a platform series. The row lock prevents gaps and duplicates. */
function next_number(string $series, string $prefix): string
{
    q('INSERT IGNORE INTO platform_settings (setting_key, setting_value, description) VALUES (?, ?, ?)', ["next_$series", '1', 'Automatic number series']);
    $n = (int) q('SELECT setting_value FROM platform_settings WHERE setting_key = ? FOR UPDATE', ["next_$series"])->fetchColumn();
    q('UPDATE platform_settings SET setting_value = ? WHERE setting_key = ?', [(string) ($n + 1), "next_$series"]);
    return $prefix . '-' . str_pad((string) $n, 6, '0', STR_PAD_LEFT);
}
/** Every billing change locks the tenant first, so changes to one tenant happen one at a time. */
function lock_tenant(int $id): array
{
    $t = one('SELECT * FROM tenants WHERE id = ? FOR UPDATE', [$id]);
    if ($t === null) { throw new DomainException('That institution was not found.'); }
    return $t;
}
function latest_subscription(int $tenantId): ?array
{
    return one("SELECT s.*, p.name AS plan_name, p.grace_days, p.is_active AS plan_active FROM subscriptions s JOIN subscription_plans p ON p.id = s.plan_id WHERE s.tenant_id = ? AND s.status <> 'superseded' ORDER BY s.id DESC LIMIT 1", [$tenantId]);
}
function open_invoice(int $tenantId): ?array { return one("SELECT * FROM subscription_invoices WHERE tenant_id = ? AND status IN ('issued','part_paid','overdue') ORDER BY period_start, id LIMIT 1", [$tenantId]); }

function issue_invoice(array $sub, string $start, string $today): int
{
    if (open_invoice((int) $sub['tenant_id']) !== null) { throw new DomainException('There is already an unpaid invoice for this institution.'); }
    $rate = setting('billing_tax_rate', '0'); $net = bcadd($sub['price'], '0', 2);
    $tax = bcadd(bcdiv(bcmul($net, $rate, 8), '100', 8), '0.005', 2); $total = bcadd($net, $tax, 2); $free = bccomp($total, '0', 2) === 0;
    q('INSERT INTO subscription_invoices (tenant_id, subscription_id, invoice_number, issue_date, due_date, period_start, period_end, currency, subtotal, tax_amount, total_amount, status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
        [$sub['tenant_id'], $sub['id'], next_number('invoice_number', 'KDX-INV'), $today, max($today, $start), $start, period_end($start, $sub['billing_cycle']), $sub['currency'], $net, $tax, $total, $free ? 'paid' : 'issued']);
    $id = (int) $GLOBALS['db']->lastInsertId();
    audit('invoice.issued', 'success', ['target_type' => 'subscription_invoice', 'target_id' => $id, 'after' => ['tenant_id' => $sub['tenant_id'], 'total' => $total, 'currency' => $sub['currency']]]);
    $how = setting('billing_payment_instructions'); if (!$free) { tell_institution((int) $sub['tenant_id'], 'plan.invoice', ['number' => q('SELECT invoice_number FROM subscription_invoices WHERE id = ?', [$id])->fetchColumn(), 'amount' => money($total, $sub['currency']), 'from' => long_date($start), 'to' => long_date(period_end($start, $sub['billing_cycle'])), 'due' => long_date(max($today, $start)), 'how' => $how === '' ? '' : "\n\nHow to pay:\n$how"], (string) $id); }
    if ($free) { q('UPDATE subscriptions SET current_period_end = GREATEST(current_period_end, ?) WHERE id = ?', [period_end($start, $sub['billing_cycle']), $sub['id']]); }
    return $id;
}
/** Cancels unpaid invoices before a plan change or fresh renewal. Part-paid invoices must be settled first. */
function void_unpaid(int $tenantId): void
{
    foreach (q("SELECT id, invoice_number, paid_amount FROM subscription_invoices WHERE tenant_id = ? AND status IN ('issued','part_paid','overdue') FOR UPDATE", [$tenantId])->fetchAll() as $i) {
        if (bccomp($i['paid_amount'], '0', 4) > 0) { throw new DomainException("Invoice {$i['invoice_number']} is part paid. Complete or reverse its payment first."); }
        q("UPDATE subscription_invoices SET status = 'void' WHERE id = ?", [$i['id']]);
        audit('invoice.voided', 'success', ['target_type' => 'subscription_invoice', 'target_id' => $i['id']]); tell_institution($tenantId, 'plan.void', ['number' => $i['invoice_number']], (string) $i['id']);
    }
}
/** Brings a tenant's subscription, invoices and access up to date. Safe to run any number of times. */
function refresh_subscription(int $tenantId, string $today): void
{
    $tenant = lock_tenant($tenantId);
    for ($turn = 0; $turn < 3; $turn++) {
        $s = latest_subscription($tenantId);
        if ($s === null) { return; }
        if ($s['status'] === 'cancelled') { $new = 'cancelled'; $graceEnd = null; break; }
        $end = $s['current_period_end']; $lead = (int) setting('invoice_lead_days', '7'); $live = in_array($s['status'], ['trial', 'active', 'grace'], true); $graceEnd = null;
        if ($live && $s['auto_renew'] && $s['cancelled_at'] === null && !in_array($tenant['status'], ['suspended', 'archived'], true) && $today >= shift_days($end, -$lead) && open_invoice($tenantId) === null) {
            // After a long gap the invoice still covers the period that directly follows the last one.
            issue_invoice($s, shift_days($end, 1), $today);
            if (bccomp($s['price'], '0', 2) === 0 && $turn < 2) { continue; }
        }
        if ($today <= $end) { $new = $s['trial_ends_on'] !== null && $end === $s['trial_ends_on'] ? 'trial' : 'active'; }
        elseif ($s['cancelled_at'] !== null) { $new = 'cancelled'; }
        else { $graceEnd = shift_days($end, (int) $s['grace_days']); $new = $today <= $graceEnd ? 'grace' : 'expired'; }
        break;
    }
    if ($new !== $s['status'] || $graceEnd !== $s['grace_ends_on']) {
        q('UPDATE subscriptions SET status = ?, grace_ends_on = ? WHERE id = ?', [$new, $graceEnd, $s['id']]);
        if ($new !== $s['status']) { audit('subscription.status_changed', 'success', ['target_type' => 'subscription', 'target_id' => $s['id'], 'before' => ['status' => $s['status']], 'after' => ['status' => $new, 'tenant_id' => $tenantId]]); }
        // A payment has an email of its own. A new institution without a trial starts with an invoice, so its first day is no news.
        $tell = ['grace' => 'plan.grace', 'expired' => 'plan.read_only', 'cancelled' => 'plan.ended'][$new] ?? null;
        if ($tell !== null && $new !== $s['status'] && !in_array($tenant['status'], ['suspended', 'archived'], true) && ($new !== 'grace' || $s['starts_on'] <= $s['current_period_end'])) { tell_institution($tenantId, $tell, ['end' => long_date($s['current_period_end']), 'last' => long_date($graceEnd)], $s['current_period_end']); }
    }
    q("UPDATE subscription_invoices SET status = 'overdue' WHERE tenant_id = ? AND status IN ('issued','part_paid') AND due_date < ?", [$tenantId, $today]);
    if (!in_array($tenant['status'], ['suspended', 'archived'], true)) {
        $access = ['trial' => 'trial', 'active' => 'active', 'grace' => 'grace'][$new] ?? 'read_only';
        if ($access !== $tenant['status']) { q('UPDATE tenants SET status = ?, status_reason = NULL WHERE id = ?', [$access, $tenantId]); }
    }
}
/** Recalculates an invoice after a payment or reversal, then the access period. */
function settle_invoice(int $invoiceId, string $today): void
{
    $i = one('SELECT * FROM subscription_invoices WHERE id = ? FOR UPDATE', [$invoiceId]);
    $paid = (string) q('SELECT COALESCE(SUM(CASE WHEN reversal_of_id IS NULL THEN amount ELSE -amount END), 0) FROM subscription_payments WHERE tenant_id = ? AND invoice_id = ?', [$i['tenant_id'], $invoiceId])->fetchColumn();
    $full = bccomp($paid, $i['total_amount'], 4) === 0; $was = $i['status'] === 'paid';
    q('UPDATE subscription_invoices SET paid_amount = ?, status = ? WHERE id = ?', [$paid, $full ? 'paid' : ($i['due_date'] < $today ? 'overdue' : (bccomp($paid, '0', 4) > 0 ? 'part_paid' : 'issued')), $invoiceId]);
    $s = latest_subscription((int) $i['tenant_id']);
    if ($full && !$was && $s !== null) {
        $renewed = $s['status'] === 'cancelled' ? ", cancelled_at = NULL, status = 'expired'" : '';
        q("UPDATE subscriptions SET current_period_end = GREATEST(current_period_end, ?)$renewed WHERE id = ?", [$i['period_end'], $s['id']]);
    } elseif ($was && !$full && $s !== null && $s['current_period_end'] === $i['period_end']) {
        q('UPDATE subscriptions SET current_period_end = ? WHERE id = ?', [shift_days($i['period_start'], -1), $s['id']]);
    }
    refresh_subscription((int) $i['tenant_id'], $today);
}
function plan_limits(int $planId): array { $r = []; foreach (q('SELECT * FROM plan_limits WHERE plan_id = ?', [$planId]) as $l) { $r[$l['limit_key']] = $l; } return $r; }
function tenant_usage(int $t): array
{
    $r = one("SELECT (SELECT COUNT(*) FROM branches WHERE tenant_id = ? AND status <> 'closed') AS branches, (SELECT COUNT(*) FROM users WHERE tenant_id = ? AND status <> 'archived') AS users,
        (SELECT COUNT(*) FROM customers WHERE tenant_id = ? AND status <> 'closed') AS customers,
        (SELECT COALESCE(SUM(size_bytes),0) FROM customer_documents WHERE tenant_id = ?) + (SELECT COALESCE(SUM(size_bytes),0) FROM loan_documents WHERE tenant_id = ?) AS bytes", [$t, $t, $t, $t, $t]);
    return ['branches' => (int) $r['branches'], 'users' => (int) $r['users'], 'customers' => (int) $r['customers'], 'storage_mb' => (int) ceil($r['bytes'] / 1048576)];
}
/** Lists each limit that current usage would exceed. */
function limits_exceeded(int $tenantId, int $planId): array
{
    $limits = plan_limits($planId); $over = [];
    foreach (tenant_usage($tenantId) as $k => $used) { $l = $limits[$k] ?? null; if ($l === null || (!$l['is_unlimited'] && $used > (int) $l['limit_value'])) { $over[] = PLAN_QUANTITIES[$k] . ' (' . $used . ' in use, limit ' . ($l['limit_value'] ?? 'not set') . ')'; } }
    return $over;
}
/** Refuses an addition that would pass the plan limit. Call after lock_tenant(). */
function need_capacity(int $tenantId, string $key, int $more = 1): void
{
    $s = latest_subscription($tenantId); $l = $s === null ? null : (plan_limits((int) $s['plan_id'])[$key] ?? null);
    need($l !== null && ($l['is_unlimited'] || tenant_usage($tenantId)[$key] + $more <= (int) $l['limit_value']), 'Your plan allows ' . number_format((int) ($l['limit_value'] ?? 0)) . ' ' . strtolower(PLAN_QUANTITIES[$key]) . '. Contact KUDIX to upgrade.');
}
// KUDIX:BLOCK BILLING END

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

$me = require_login(); require_permission('roles.view'); $t = (int) $me['tenant_id'];
$catalogue = []; foreach (q("SELECT id, code, module, action FROM permissions WHERE scope = 'tenant' ORDER BY id") as $p) { $catalogue[$p['module']][$p['action']] = $p; }
$groups = ['Administration' => ['dashboard', 'settings', 'branches', 'staff', 'roles', 'audit', 'approvals', 'support', 'support_access', 'integrations', 'messages'], 'Customers' => ['customers', 'kyc', 'customer_notes'], 'Savings and Susu' => ['savings_products', 'savings_accounts', 'savings_transactions', 'savings_interest', 'susu_products', 'susu_accounts', 'susu_collections', 'susu_payouts', 'routes', 'remittances', 'fixed_deposits'],
    'Loans' => ['loan_products', 'loan_applications', 'loans', 'loan_collateral', 'loan_recovery'], 'Cash' => ['tellers', 'teller_sessions', 'cash', 'fund_transfers'], 'Accounting' => ['accounts', 'gl_mappings', 'journals', 'periods', 'bank_accounts', 'reconciliations', 'expenses', 'salaries', 'other_income', 'budgets', 'payments'], 'Reports' => ['reports_customers', 'reports_savings', 'reports_loans', 'reports_cash', 'reports_financial']];
$other = array_diff(array_keys($catalogue), ...array_values($groups)); if ($other !== []) { $groups['Other'] = $other; }
$names = ['kyc' => 'KYC documents', 'audit' => 'Audit log', 'gl_mappings' => 'Ledger mappings', 'cash' => 'Cash movements', 'accounts' => 'Chart of accounts', 'support' => 'Support tickets', 'support_access' => 'KUDIX support access', 'routes' => 'Collection routes', 'periods' => 'Accounting periods', 'payments' => 'Electronic payments', 'savings_interest' => 'Savings interest', 'other_income' => 'Other income', 'fund_transfers' => 'Transfers of wrong entries'];
$label = static fn(string $m): string => $names[$m] ?? ucfirst(str_replace(['reports_', '_'], ['', ' '], $m));
$holds = static fn(int $role): bool => one('SELECT id FROM user_roles WHERE tenant_id = ? AND user_id = ? AND role_id = ?', [$t, $me['id'], $role]) !== null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check(); $action = input('action', 20); $reach = require_permission($action === 'create' ? 'roles.create' : 'roles.edit'); require_writable_tenant(); confirm_person(); $id = (int) input('role_id', 20);
    $ok = attempt(function () use ($action, $reach, $t, &$id, $me, $holds): void {
        need($reach === 'tenant', 'Roles apply to every branch, so only someone who works across the whole institution can change them.');
        global $db; lock_tenant($t); $name = input('name', 100); $about = input('description', 255);
        $free = static fn(int $except) => need(one('SELECT id FROM roles WHERE tenant_id = ? AND name = ? AND id <> ?', [$t, $name, $except]) === null, 'Another role already has that name.');
        if ($action === 'create') {
            need(mb_strlen($name) >= 3, 'Enter a role name of at least 3 characters.'); $free(0); $from = (int) input('copy_from', 20); $codes = $from > 0 ? role_codes($t, $from) : [];
            need(may_grant($codes), 'That role controls more than you do, so you cannot copy it.');
            $base = trim(preg_replace('/[^a-z0-9]+/', '_', strtolower($name)), '_') ?: 'role'; $code = substr($base, 0, 34); for ($n = 2; one('SELECT id FROM roles WHERE tenant_id = ? AND code = ?', [$t, $code]) !== null || one('SELECT id FROM role_templates WHERE code = ?', [$code]) !== null; $n++) { $code = substr($base, 0, 34) . "_$n"; }
            q('INSERT INTO roles (tenant_id, code, name, description) VALUES (?,?,?,?)', [$t, $code, $name, $about ?: null]); $id = (int) $db->lastInsertId();
            if ($from > 0) { q('INSERT INTO role_permissions (tenant_id, role_id, permission_id, granted_by) SELECT tenant_id, ?, permission_id, ? FROM role_permissions WHERE tenant_id = ? AND role_id = ?', [$id, $me['id'], $t, $from]); }
            audit('role.created', 'success', ['target_type' => 'role', 'target_id' => $id, 'after' => ['name' => $name, 'permissions' => $codes]]); tell_own($t, 'staff.changed', 'made the role ' . $name); return;
        }
        $r = one('SELECT * FROM roles WHERE tenant_id = ? AND id = ?', [$t, $id]); need($r !== null, 'That role was not found.'); $old = role_codes($t, $id);
        need(!$holds($id), 'You hold this role, so another administrator must change it.'); need(may_grant($old), 'This role controls more than you do, so you cannot change it.');
        if ($action === 'save') {
            need(mb_strlen($name) >= 3, 'Enter a role name of at least 3 characters.'); $free($id);
            $sent = is_array($_POST['permissions'] ?? null) ? array_filter($_POST['permissions'], 'is_string') : []; $all = q("SELECT code, id FROM permissions WHERE scope = 'tenant'")->fetchAll(PDO::FETCH_KEY_PAIR); $new = array_values(array_intersect(array_keys($all), $sent));
            // An action is useless, and confusing to audit, without permission to see the same records.
            foreach ($new as $c) { $m = strtok($c, '.'); if (isset($all["$m.view"]) && !in_array("$m.view", $new, true)) { $new[] = "$m.view"; } }
            need(may_grant($new), 'You can give control permissions only if you hold them yourself.'); $plus = array_values(array_diff($new, $old)); $minus = array_values(array_diff($old, $new));
            q('UPDATE roles SET name = ?, description = ? WHERE tenant_id = ? AND id = ?', [$name, $about ?: null, $t, $id]);
            foreach ($minus as $c) { q('DELETE FROM role_permissions WHERE tenant_id = ? AND role_id = ? AND permission_id = ?', [$t, $id, $all[$c]]); }
            foreach ($plus as $c) { q('INSERT INTO role_permissions (tenant_id, role_id, permission_id, granted_by) VALUES (?,?,?,?)', [$t, $id, $all[$c], $me['id']]); }
            need_administrator($t); audit('role.updated', 'success', ['target_type' => 'role', 'target_id' => $id, 'before' => ['name' => $r['name'], 'removed' => $minus], 'after' => ['name' => $name, 'added' => $plus]]); if ($plus !== [] || $minus !== []) { tell_own($t, 'staff.changed', 'changed what the role ' . $name . ' may do: ' . count($plus) . ' added, ' . count($minus) . ' taken away'); }
        } elseif ($action === 'switch') {
            $on = !$r['is_active']; q('UPDATE roles SET is_active = ? WHERE tenant_id = ? AND id = ?', [$on, $t, $id]); need_administrator($t); audit($on ? 'role.switched_on' : 'role.switched_off', 'success', ['target_type' => 'role', 'target_id' => $id]);
        } else { throw new DomainException('Choose an action.'); }
    });
    if ($ok) { flash('success', $action === 'create' ? 'Role created. Now choose what it can do.' : 'Saved.'); } redirect($id > 0 ? "roles.php?id=$id" : 'roles.php');
}
$id = (int) input('id', 20, $_GET);
if ($id > 0) {
    $r = one('SELECT r.*, (SELECT COUNT(*) FROM user_roles ur JOIN users u ON u.tenant_id = ur.tenant_id AND u.id = ur.user_id AND u.status <> \'archived\' WHERE ur.tenant_id = r.tenant_id AND ur.role_id = r.id) AS members FROM roles r WHERE r.tenant_id = ? AND r.id = ?', [$t, $id]);
    if ($r === null) { kudix_stop(404, 'Role not found', 'It may not exist, or you may not have access to it.'); }
    $has = role_codes($t, $id); $why = $holds($id) ? 'You hold this role, so another administrator must change it. You can copy it to a new role instead.' : (may_grant($has) ? null : 'This role controls more than you do, so you cannot change it.'); $edit = ($me['permissions']['roles.edit'] ?? '') === 'tenant' && $why === null;
    page_start($r['name'], $r['description'] ?? '');
    ?>
<section class="k-panel"><div class="k-panel-head"><h2>Role</h2><?= badge($r['is_active'] ? 'active' : 'off') ?></div><p class="mb-0"><?= number_format((int) $r['members']) ?> <?= (int) $r['members'] === 1 ? 'person has' : 'people have' ?> this role.<?php if (can('staff.view')): ?> <a href="staff.php?role=<?= $id ?>">View staff</a><?php endif; ?></p><?php if ($why !== null && can('roles.edit')): ?><p class="k-lead"><?= e($why) ?></p><?php endif; ?></section>
<form method="post"><?= csrf_field() ?><input type="hidden" name="action" value="save"><input type="hidden" name="role_id" value="<?= $id ?>">
<?php if ($edit): ?><section class="k-panel"><h2>Name</h2><div class="k-grid"><?= field('name', 'Role name', $r['name'], 'text', ['maxlength' => 100, 'required' => true]) ?><?= field('description', 'Description (optional)', $r['description'], 'text', ['maxlength' => 255]) ?></div></section><?php endif; ?>
<?php foreach ($groups as $g => $modules): ?><section class="k-panel"><h2><?= e($g) ?></h2><div class="k-perms"><?php foreach ($modules as $m): if (!isset($catalogue[$m])) { continue; } ?><fieldset><legend><?= e($label($m)) ?></legend><?php foreach ($catalogue[$m] as $a => $p): $lock = !$edit || (!can($p['code']) && in_array($m, CONTROL_MODULES, true)); ?><label class="form-check"><input class="form-check-input" type="checkbox" name="permissions[]" value="<?= e($p['code']) ?>"<?= in_array($p['code'], $has, true) ? ' checked' : '' ?><?= $lock ? ' disabled' : '' ?>><span class="form-check-label"><?= e(ucfirst(str_replace('_', ' ', $a))) ?></span></label><?php endforeach; ?></fieldset><?php endforeach; ?></div></section><?php endforeach; ?>
<?php if ($edit): ?><p class="k-lead mb-3">Changes apply at each person's next click. Choosing an action also gives permission to view.</p><button class="btn btn-primary">Save role</button><?php endif; ?></form>
<?php if ($edit): ?><section class="k-panel mt-4"><h2><?= $r['is_active'] ? 'Switch off' : 'Switch on' ?></h2><p><?= $r['is_active'] ? 'Everyone with this role loses its permissions until you switch it on again.' : 'Everyone with this role gets its permissions back.' ?></p><form method="post" data-confirm="<?= $r['is_active'] ? 'Switch off' : 'Switch on' ?> the role <?= e($r['name']) ?>?"><?= csrf_field() ?><input type="hidden" name="action" value="switch"><input type="hidden" name="role_id" value="<?= $id ?>"><button class="btn <?= $r['is_active'] ? 'btn-outline-danger' : 'btn-primary' ?>"><?= $r['is_active'] ? 'Switch off' : 'Switch on' ?></button></form></section><?php endif; ?>
<?php
    page_end(); exit;
}
$roles = q("SELECT r.id, r.name, r.description, r.is_system, r.is_active, (SELECT COUNT(*) FROM user_roles ur JOIN users u ON u.tenant_id = ur.tenant_id AND u.id = ur.user_id AND u.status <> 'archived' WHERE ur.tenant_id = r.tenant_id AND ur.role_id = r.id) AS members, (SELECT COUNT(*) FROM role_permissions x WHERE x.tenant_id = r.tenant_id AND x.role_id = r.id) AS perms FROM roles r WHERE r.tenant_id = ? ORDER BY r.is_active DESC, r.name", [$t])->fetchAll(); $off = array_filter($roles, static fn($r) => !$r['is_active']); $every = isset($_GET['all']) || count($off) === count($roles);
page_start('Roles', 'A role is a set of permissions you give to staff.');
?>
<section class="k-panel" data-find="Find a role"><div class="table-responsive"><table class="table"><thead><tr><th>Role</th><th class="k-num">Permissions</th><th class="k-num">Staff</th><th>Type</th><th>Status</th></tr></thead><tbody><?php foreach ($every ? $roles : array_diff_key($roles, $off) as $r): ?><tr><td><a href="roles.php?id=<?= $r['id'] ?>"><?= e($r['name']) ?></a><?php if ($r['description'] !== null): ?><br><small><?= e($r['description']) ?></small><?php endif; ?></td><td class="k-num"><?= number_format((int) $r['perms']) ?></td><td class="k-num"><?= number_format((int) $r['members']) ?></td><td><?= $r['is_system'] ? 'Standard' : 'Your own' ?></td><td><?= badge($r['is_active'] ? 'active' : 'off') ?></td></tr><?php endforeach; ?></tbody></table></div><?php if ($off !== [] && !$every): ?><p class="mb-0"><a href="roles.php?all=1">Show <?= count($off) === 1 ? 'the role that is' : 'the ' . count($off) . ' roles that are' ?> switched off</a></p><?php endif; ?></section>
<?php if (($me['permissions']['roles.create'] ?? '') === 'tenant'): ?><section class="k-panel"><h2>Create a role</h2><form method="post"><?= csrf_field() ?><input type="hidden" name="action" value="create"><div class="k-grid"><?= field('name', 'Role name', '', 'text', ['maxlength' => 100, 'required' => true, 'minlength' => 3]) ?><?= choice('copy_from', 'Start from', ['' => 'No permissions'] + array_column(array_filter($roles, static fn($r) => $r['is_active'] && may_grant(role_codes($t, (int) $r['id']))), 'name', 'id')) ?><?= field('description', 'Description (optional)', '', 'text', ['maxlength' => 255]) ?></div><button class="btn btn-primary">Create role</button></form></section><?php endif; ?>
<?php
page_end();

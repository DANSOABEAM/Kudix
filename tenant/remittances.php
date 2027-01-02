<?php
declare(strict_types=1);
/**
 * KUDIX MICRO BANKING: tenant/remittances.php
 * Collector cash: hand over, receive at a till, review differences, and what each collector holds.
 * Permission: remittances.view, .create, .approve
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

// KUDIX:BLOCK CUSTOMERS START
// Customer rules: who may see a record, form fields, duplicate checks and what KYC needs.

const CUSTOMER_TYPES = ['individual' => 'Individual', 'joint' => 'Joint', 'group' => 'Group', 'corporate' => 'Business or organisation'];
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

/** The area list and the officer list. Choosing an area chooses its officer and branch, and choosing an officer first chooses their area. */
function area_inputs(array $areas, array $officers, array $v, bool $must = true, string $more = ''): string
{
    $map = array_map(static fn($a) => [$a['cashier'] !== null ? (int) $a['cashier_user_id'] : 0, (int) $a['branch_id']], $areas); $names = array_map(static fn($a) => $a['name'] . ', ' . $a['branch'], $areas);
    return '<div class="' . ($more === '' ? 'k-grid' : 'k-four') . '" data-areas="' . e((string) json_encode($map === [] ? new stdClass() : $map)) . '">' . choice('area_id', 'Area', ['' => 'Choose the area'] + $names, $v['area_id'] ?? '', ['required' => $must], 'The officer of the area is chosen for you') . choice('officer', 'Officer', ['' => 'Officer of the area'] + officer_names($officers), $v['officer'] ?? '', [], 'Every officer, with the areas where they work') . $more . '</div>';
}
/** Reads the area and officer. The officer of the area is used when none is chosen. Returns [area or null, officer ID or null, branch ID or null]. */
function area_values(int $t, array $areas): array
{
    $area = (int) input('area_id', 20); $o = (int) input('officer', 20); need($area === 0 || isset($areas[$area]), 'Choose an area from the list.'); $a = $areas[$area] ?? null; if ($o === 0 && $a !== null && $a['cashier'] !== null) { $o = (int) $a['cashier_user_id']; }
    need($o === 0 || isset(officers($t)[$o]), 'Choose an officer who is active.'); return [$a, $o ?: null, $a === null ? null : (int) $a['branch_id']];
}
const GUARANTOR_FIELDS = ['full_name' => ['Full name', 150], 'relationship' => ['Relationship to the customer', 60], 'phone' => ['Phone', 25], 'alt_phone' => ['Second phone (optional)', 25], 'id_type' => ['ID type', 40], 'id_number' => ['ID number', 60], 'occupation' => ['Occupation', 100], 'workplace' => ['Place of work (optional)', 150], 'address' => ['House or area where they live', 255]];
/** Form for a guarantor. $v holds values by column name. */
function guarantor_inputs(array $v = [], bool $pictures = true, string $photo = 'g_photo'): string
{
    $o = ''; foreach (GUARANTOR_FIELDS as $k => [$l, $max]) { $o .= $k === 'id_type' ? choice('g_id_type', $l, ['' => 'Choose'] + ID_TYPES, $v[$k] ?? '') : field('g_' . $k, $l, $v[$k] ?? '', str_contains($k, 'phone') ? 'tel' : 'text', ['maxlength' => $max]); }
    return '<div class="k-four">' . $o . ($pictures ? field($photo, 'Picture of the guarantor', '', 'file', ['accept' => 'image/png,image/jpeg', 'data-shrink' => 800], 'JPG or PNG, up to 2 MB') : '') . '</div>';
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

// Titles of people in Ghana, in groups for the list on the form.
const CUSTOMER_TITLES = [
    'Everyday' => ['Mr', 'Mrs', 'Ms', 'Miss', 'Master', 'Madam', 'Mx'],
    'Learned and professional' => ['Dr', 'Dr (Mrs)', 'Prof', 'Prof (Mrs)', 'Ing', 'Arc', 'Surv', 'Pharm', 'Nurse', 'Teacher', 'Lawyer', 'Barrister', 'Esq'],
    'Christian' => ['Rev', 'Rev Dr', 'Rev Mrs', 'Rev Fr', 'Rev Sr', 'Very Rev', 'Rt Rev', 'Most Rev', 'Pastor', 'Osofo', 'Osofo Maame', 'Bishop', 'Archbishop', 'Cardinal', 'Apostle', 'Prophet', 'Prophetess', 'Evangelist', 'Elder', 'Deacon', 'Deaconess', 'Catechist', 'Father', 'Brother', 'Sister'],
    'Muslim' => ['Alhaji', 'Hajia', 'Imam', 'Chief Imam', 'Sheikh', 'Mallam', 'Ustaz'],
    'Chiefs and elders' => ['Nana', 'Nii', 'Naa', 'Nene', 'Manye', 'Togbe', 'Torgbui', 'Mama', 'Ohemaa', 'Daasebre', 'Osabarima', 'Okyeame', 'Naba', 'Kuoro', 'Chief', 'Queen Mother', 'Opanyin', 'Obaapanyin'],
    'Public office' => ['Hon', 'Rt Hon', 'H.E.', 'Ambassador', 'Justice', 'Sir', 'Lady', 'Dame'],
    'Armed forces' => ['Gen', 'Lt Gen', 'Maj Gen', 'Brig Gen', 'Col', 'Lt Col', 'Maj', 'Capt', 'Lt', '2nd Lt', 'WO I', 'WO II', 'S/Sgt', 'Sgt', 'Cpl', 'L/Cpl', 'Pte', 'Commodore', 'Cdr', 'Air Cdre', 'Wg Cdr', 'Sqn Ldr', 'Flt Lt'],
    'Police and other services' => ['IGP', 'COP', 'DCOP', 'ACP', 'C/Supt', 'Supt', 'DSP', 'ASP', 'C/Insp', 'Insp', 'Const'],
];
/** A title as it stands in the list, whatever its capitals and full stops, or null when none is given. */
function customer_title(?string $typed): ?string
{
    if ($typed === null) { return null; } $plain = static fn(string $x): string => mb_strtolower((string) preg_replace('/[.\s]+/', '', $x));
    foreach (array_merge(...array_values(CUSTOMER_TITLES)) as $x) { if ($plain($x) === $plain($typed)) { return $x; } } throw new DomainException("Choose the title from the list. \"$typed\" is not in it.");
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
        $about = ['title' => customer_title($v('title', 20)), 'first_name' => $v('first_name', 80), 'middle_name' => $v('middle_name', 80), 'last_name' => $v('last_name', 80), 'gender' => $v('gender', 20), 'date_of_birth' => $date('date_of_birth', 'date of birth'), 'marital_status' => $v('marital_status', 30), 'nationality' => $v('nationality', 60), 'id_type' => $v('id_type', 40), 'id_number' => $v('id_number', 60),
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
    $f = static fn(string $k, string $l, int $max = 100, string $kind = 'text', array $x = [], string $help = '') => field($k, $l, $v[$k] ?? '', $kind, ($kind === 'date' ? [] : ['maxlength' => $max]) + $x, $help);
    $phones = $f('phone', 'Phone', 25, 'tel', ['required' => true]) . $f('alt_phone', 'Second phone (optional)', 25, 'tel'); $email = $f('email', 'Email address (optional)', 190, 'email'); $class = $f('classification', 'Classification (optional)', 60, 'text', [], 'Your own grouping, such as Trader or Salaried');
    if ($type === 'individual') {
        // What is not needed stays folded away.
        $more = '<details class="k-extra"><summary>More details (optional)</summary><div class="k-four mt-2">' . $f('middle_name', 'Middle names', 80) . choice('marital_status', 'Marital status', ['' => 'Not given', 'single' => 'Single', 'married' => 'Married', 'divorced' => 'Divorced', 'widowed' => 'Widowed'], $v['marital_status'] ?? '') . $f('nationality', 'Nationality', 60) . $f('id_issued_on', 'ID issued on', 10, 'date') . $f('id_expires_on', 'ID expires on', 10, 'date') . $f('occupation', 'Occupation')
            . field('monthly_income', 'Monthly income', isset($v['monthly_income']) && is_numeric($v['monthly_income']) ? money($v['monthly_income']) : ($v['monthly_income'] ?? ''), 'text', ['inputmode' => 'decimal', 'maxlength' => 20]) . $f('employer', 'Employer or business', 150) . $class . '</div></details>';
        return form_part('Person', 'As written on the ID card', '<div class="k-four">' . choice('title', 'Title (optional)', ['' => 'Choose a title'] + array_map(static fn(array $x): array => array_combine($x, $x), CUSTOMER_TITLES), $v['title'] ?? '') . $f('first_name', 'First name', 80, 'text', ['required' => true]) . $f('last_name', 'Last name', 80, 'text', ['required' => true]) . $f('date_of_birth', 'Date of birth', 10, 'date') . choice('gender', 'Gender (optional)', ['' => 'Not given', 'female' => 'Female', 'male' => 'Male', 'other' => 'Other'], $v['gender'] ?? '')
            . choice('id_type', 'ID type', ['' => 'Not given yet'] + ID_TYPES, $v['id_type'] ?? '') . $f('id_number', 'ID number', 60, 'text', [], 'Ghana Card: GHA-123456789-0') . '</div>' . $more) . form_part('Contact', 'How we reach the customer', '<div class="k-four">' . $phones . $email . '</div>');
    }
    if ($type === 'corporate') {
        return form_part('Organisation', 'As written on the certificate', '<div class="k-four">' . $f('registered_name', 'Registered name', 190, 'text', ['required' => true]) . $f('registration_number', 'Registration number', 60) . $f('tax_number', 'Tax number (optional)', 60) . $f('business_type', 'Type of organisation (optional)', 80) . $f('industry', 'Industry (optional)', 80) . $f('registered_on', 'Registered on (optional)', 10, 'date') . $class . '</div>')
            . form_part('Contact', 'Who speaks for the organisation', '<div class="k-four">' . $phones . $f('contact_person', 'Contact person', 150) . $f('contact_phone', 'Contact person\'s phone', 25, 'tel') . $email . '</div>');
    }
    return form_part(CUSTOMER_TYPES[$type] . ' customer', $type === 'joint' ? 'Two or more people together' : 'People who save and borrow together', '<div class="k-four">' . $f('display_name', $type === 'joint' ? 'Name for this joint customer' : 'Group name', 190, 'text', ['required' => true], 'Register each member as an individual first. You add them on the next page.') . $class . '</div>') . form_part('Contact', 'How we reach them', '<div class="k-four">' . $phones . $email . '</div>');
}
/** The picture of a new customer, shown in the round frame as soon as it is chosen. A phone offers its camera too. */
function picture_part(string $type): string
{
    return form_part('Picture', $type === 'corporate' ? 'The logo, or a picture of the shop' : ($type === 'individual' ? 'The face of the customer' : 'All members together'), '<div class="k-pick"><span class="k-pick-face" aria-hidden="true"><i class="fa-solid fa-' . ['corporate' => 'building', 'individual' => 'user', 'group' => 'people-group'][$type === 'joint' ? 'group' : $type] . '"></i></span>'
        . field('photo', $type === 'corporate' ? 'Upload a logo or picture' : 'Upload a picture', '', 'file', ['accept' => 'image/png,image/jpeg', 'data-shrink' => 800], 'JPG or PNG, up to 2 MB. It is shown beside the name everywhere.') . '</div>');
}
/** One part of a long form: its name on the left, its boxes on the right in lines of four. */
function form_part(string $title, string $hint, string $boxes): string { return '<div class="k-part"><div class="k-part-name"><h2>' . e($title) . '</h2><p>' . e($hint) . '</p></div><div>' . $boxes . '</div></div>'; }
function address_inputs(array $v, bool $need = false): string
{
    $o = $more = ''; foreach (['line1' => ['Street or area', 255], 'city' => ['City or town (optional)', 80], 'ghanapost_gps' => ['GhanaPost GPS (optional)', 20], 'landmark' => ['Nearest landmark', 255], 'district' => ['District', 80], 'region' => ['Region', 80]] as $k => [$l, $max]) { $x = field($k, $l, $v[$k] ?? '', 'text', ['maxlength' => $max, 'required' => $need && $k === 'line1']); if (in_array($k, ['landmark', 'district', 'region'], true)) { $more .= $x; } else { $o .= $x; } }
    return '<div class="k-four">' . $o . '</div><details class="k-extra"><summary>Landmark, district and region (optional)</summary><div class="k-four mt-2">' . $more . '</div></details>';
}
/**
 * A phone number, an email address and an ID or registration number belong to one customer only.
 * People are compared with people, and groups and organisations with each other, because a group or a shop often uses the phone of its leader or owner.
 */
function only_one_customer(int $t, string $type, array $main, ?array $about, int $except = 0): void
{
    need($main['alt_phone'] === null || $main['alt_phone'] !== $main['phone'], 'The second phone number is the same as the first one. Leave it empty or enter another.'); $kind = $type === 'individual' ? "c.customer_type = 'individual'" : "c.customer_type <> 'individual'";
    $free = static function (string $what, string $where, array $p, string $join = '') use ($t, $except, $kind): void { $x = one("SELECT c.customer_number FROM customers c $join WHERE c.tenant_id = ? AND c.id <> ? AND $kind AND ($where) LIMIT 1", [$t, $except, ...$p]); need($x === null, "$what already belongs to customer " . ($x['customer_number'] ?? '') . '. Each customer needs their own.'); };
    foreach (array_filter([$main['phone'], $main['alt_phone']]) as $n) { $free("The phone number $n", 'c.phone = ? OR c.alt_phone = ?', [$n, $n]); }
    if ($main['email'] !== null) { $free('The email address ' . $main['email'], 'c.email = ?', [$main['email']]); }
    if (($about['id_number'] ?? null) !== null) { $free('That ID number', 'i.id_number = ?', [$about['id_number']], 'JOIN customer_individuals i ON i.tenant_id = c.tenant_id AND i.customer_id = c.id'); }
    if (($about['registration_number'] ?? null) !== null) { $free('That registration number', 'o.registration_number = ?', [$about['registration_number']], 'JOIN customer_corporates o ON o.tenant_id = c.tenant_id AND o.customer_id = c.id'); }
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
    only_one_customer($t, $type, $main, $about); $me = (int) $GLOBALS['kudixAccount']['id']; $add = static function (string $table, array $row): int { q("INSERT INTO $table (" . implode(', ', array_keys($row)) . ') VALUES (' . implode(',', array_fill(0, count($row), '?')) . ')', array_values($row)); return (int) $GLOBALS['db']->lastInsertId(); };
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
        $a = $accounts[$id]; need($side === 'credit' || !is_gf($a) || ($type === 'withdrawal' && (($o['approver'] ?? null) !== null || (function_exists('gf_approver') && gf_approver((int) $a['branch_id'])))) || ($type === 'loan_repayment' && !empty($o['gf'])) || ($type === 'transfer_out' && !empty($o['correction'])), 'Money leaves a guaranteed fund only after approval: to the customer in cash, or to their loan.');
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
        $a = $accounts[$out]; need(!is_gf($a) || $r['kind'] === 'withdrawal', 'A guaranteed fund cannot be transferred.'); need(!is_gf($a) || $request !== null || (function_exists('gf_approver') && gf_approver((int) $a['branch_id'])), 'Taking money out of a guaranteed fund needs approval first.'); if (is_gf($a)) { $owes = gf_loan_left($t, (int) $a['customer_id']); need($owes === null, (string) $owes); } check_paying_out($t, $a, $amount, $date); $notes[] = check_signers($t, $a, $r['signers'] ?? []);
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
/** Records whole contributions and returns the receipt number. */
function post_collection(int $t, array $day, int $id, int $times, string $proof, ?string $notes): string
{
    $a = one('SELECT id, route_id FROM susu_accounts WHERE tenant_id = ? AND id = ?', [$t, $id]); need($a !== null, 'That susu account was not found.'); $from = collecting_cash($t, $day, $a); $cash = $from['cash']; $route = $a['route_id']; $a = lock_susu($t, $id); $me = (int) $GLOBALS['kudixAccount']['id']; $cur = $a['currency'];
    need($a['route_id'] === $route, 'This account has just moved to another route. Open it again.'); need($a['status'] === 'active', 'This susu account is ' . $a['status'] . ' and cannot take contributions.'); need($a['customer']['status'] === 'active', 'This customer is not active.'); need(!is_own_customer($t, $me, (int) $a['customer_id']), 'Staff cannot handle transactions on their own account. Ask a colleague.');
    need($day['allow_interbranch'] || (int) $cash['branch_id'] === (int) $a['branch_id'], 'Your institution allows transactions only at the account\'s own branch.'); need(payout_request($t, $id) === null, 'A payout of this account is waiting. Finish or cancel it first.'); need(isset(SUSU_PROOF[$proof]), 'Choose how the customer confirmed.');
    $p = susu_progress($t, $a, $day['business_date']); need($p['left'] > 0, 'Every contribution of this cycle has been paid. Pay the customer out and start the next cycle.'); need($times >= 1 && $times <= $p['left'], 'Enter between 1 and ' . $p['left'] . ' contributions.');
    $amount = bcmul($a['contribution_amount'], (string) $times, 4); $b = (int) $a['branch_id']; $cust = (int) $a['customer_id']; $date = $day['business_date']; $fee = '0';
    if ($a['product']['commission_timing'] === 'first_contribution' && !commission_taken($t, $a)) { $fee = susu_commission($a, bcadd($a['balance'], $amount, 4), (int) $day['currency_decimals']); }
    $ref = tenant_number($t, 'receipt_sc', 'SC-'); $gl = gl_account($t, 'susu.control', $date, $b, (int) $a['susu_product_id']);
    $lines = [[(int) $cash['branch_id'], (int) $cash['gl_account_id'], $amount, $cust, 'cash_account', (int) $cash['id']], [$b, $gl, '-' . $amount, $cust, 'susu_account', $id]];
    if (bccomp($fee, '0', 4) > 0) { $lines[] = [$b, $gl, $fee, $cust, 'susu_account', $id]; $lines[] = [$b, gl_account($t, 'susu.commission_income', $date, $b, (int) $a['susu_product_id']), '-' . $fee, $cust, 'susu_commission', $id]; }
    $j = post_journal($t, ['branch' => (int) $cash['branch_id'], 'date' => $date, 'currency' => $cur, 'source' => 'susu', 'reference' => $ref, 'description' => 'Susu contribution ' . $a['account_number'] . ' ' . $a['customer']['display_name']], $lines);
    move_cash($t, $cash, $from['session'], 'in', $amount, ['journal' => $j, 'date' => $date, 'type' => 'susu_collection', 'source' => 'susu', 'reference' => $ref, 'customer' => $cust]);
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

$me = require_login(); $scope = require_permission('remittances.view'); $t = (int) $me['tenant_id']; $set = one('SELECT * FROM tenant_settings WHERE tenant_id = ?', [$t]); $cur = $set['currency'];
$at = static function (string $perm, int $branch) use ($me): bool { $s = $me['permissions'][$perm] ?? null; return $s === 'tenant' || ($s === 'branch' && in_array($branch, my_branches(), true)); };
$till = one("SELECT l.*, c.name FROM tellers l JOIN cash_accounts c ON c.tenant_id = l.tenant_id AND c.id = l.cash_account_id WHERE l.tenant_id = ? AND l.user_id = ? AND l.status = 'active'", [$t, $me['id']]);
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check(); $do = input('do', 20); $perm = ['hand' => 'remittances.create', 'hand_for' => 'remittances.approve', 'receive' => 'remittances.create', 'cancel' => 'remittances.view', 'accept' => 'remittances.approve', 'refuse' => 'remittances.approve'][$do] ?? null; if ($perm === null) { kudix_stop(400, 'Nothing was changed', 'Open the page again and choose an action.'); } require_permission($perm); require_writable_tenant('susu'); $row = (int) input('row', 20); $said = 'Saved.'; $go = 'remittances.php';
    $ok = attempt(function () use ($do, $row, $t, $me, $at, &$said, &$go): void {
        $day = business_day($t); $cur = $day['currency']; $dec = (int) $day['currency_decimals']; $why = input('reason', 500); $mine = (int) $me['id'];
        if ($do === 'hand' || $do === 'hand_for') {
            $c = one("SELECT * FROM cash_accounts WHERE tenant_id = ? AND id = ? AND cash_type = 'collector'", [$t, $row]); need($c !== null && ($do === 'hand' ? (int) $c['custodian_user_id'] === $mine : $at('remittances.approve', (int) $c['branch_id'])), 'You cannot hand over this cash.'); $c = lock_cash($t, $row); need(waiting_remittance($t, $row) === null, 'A handover is already waiting for a teller.'); need(bccomp($c['balance'], '0', 4) > 0, 'There is no cash to hand over.');
            $n = parse_money(input('amount', 20), $dec); need($n !== null && bccomp($n, '0', 4) > 0, 'Count the cash and enter the total.'); $d = bcsub($n, $c['balance'], 4); $same = bccomp($d, '0', 4) === 0; need($same || $why !== '', 'The records show ' . money($c['balance'], $cur) . '. Count again, or explain the difference of ' . money($d, $cur) . '.');
            q('INSERT INTO collector_remittances (tenant_id, branch_id, reference, txn_date, currency, amount, status, channel, created_by, collector_user_id, from_cash_account_id, expected_amount, difference, difference_reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)', [$t, $c['branch_id'], $ref = tenant_number($t, 'remittance', 'RM-'), $day['business_date'], $cur, $n, $same ? 'initiated' : 'pending_approval', 'field', $mine, $c['custodian_user_id'], $row, $c['balance'], $d, $same ? null : $why]);
            audit('remittance.declared', 'success', ['branch_id' => $c['branch_id'], 'target_type' => 'collector_remittance', 'target_id' => $GLOBALS['db']->lastInsertId(), 'reason' => $same ? null : $why, 'after' => ['reference' => $ref, 'amount' => $n, 'expected' => $c['balance'], 'difference' => $d]]); $said = $same ? 'Take the cash to a teller. It leaves your account when the teller has counted it.' : 'A supervisor must review the difference before a teller can receive the cash.'; return;
        }
        if ($do === 'receive') { $n = parse_money(input('counted', 20), $dec); need($n !== null, 'Count the cash and enter the total.'); $x = receive_remittance($t, $day, $row, $n); $said = money($x['amount'], $cur) . ' added to your till.'; $go = 'susu_receipt.php?ref=' . rawurlencode($x['reference']) . '&new=1'; return; }
        $x = one("SELECT * FROM collector_remittances WHERE tenant_id = ? AND id = ? AND status IN ('initiated','pending_approval','approved') FOR UPDATE", [$t, $row]); need($x !== null, 'This handover is no longer waiting.'); $own = in_array($mine, [(int) $x['collector_user_id'], (int) $x['created_by']], true);
        $log = static fn(string $what) => audit("remittance.$what", 'success', ['branch_id' => $x['branch_id'], 'target_type' => 'collector_remittance', 'target_id' => $row, 'reason' => $why ?: null, 'after' => ['reference' => $x['reference'], 'amount' => $x['amount'], 'difference' => $x['difference']]]);
        if ($do === 'cancel') { need($own || $at('remittances.approve', (int) $x['branch_id']), 'Only the collector or a supervisor can cancel this.'); q("UPDATE collector_remittances SET status = 'cancelled', notes = ? WHERE tenant_id = ? AND id = ?", ['Cancelled by ' . $me['full_name'], $t, $row]); $log('cancelled'); $said = 'Cancelled. The cash is still with the collector.'; return; }
        need($x['status'] === 'pending_approval', 'This difference has already been reviewed.'); need($at('remittances.approve', (int) $x['branch_id']), 'You cannot review cash of that branch.'); need(!$own, 'Someone else must review this difference.'); need($why !== '', 'Write what you found.');
        if ($do === 'refuse') { q("UPDATE collector_remittances SET status = 'cancelled', notes = ? WHERE tenant_id = ? AND id = ?", [mb_substr('Sent back: ' . $why, 0, 500), $t, $row]); $log('sent_back'); $said = 'Sent back. The collector counts and hands over again.'; return; }
        q("UPDATE collector_remittances SET status = 'approved', approved_by = ?, approved_at = UTC_TIMESTAMP(), notes = ? WHERE tenant_id = ? AND id = ?", [$mine, $why, $t, $row]); $log('difference_accepted'); $said = 'Accepted. A teller can now receive the cash.';
    });
    if ($ok && $go === 'remittances.php') { flash('success', $said); } redirect($ok ? $go : 'remittances.php');
}
$live = $me['tenant_status'] !== 'read_only' && in_array('susu', $me['modules'], true); $mine = q("SELECT c.*, b.name AS branch FROM cash_accounts c JOIN branches b ON b.tenant_id = c.tenant_id AND b.id = c.branch_id WHERE c.tenant_id = ? AND c.custodian_user_id = ? AND c.cash_type = 'collector' ORDER BY b.name", [$t, $me['id']])->fetchAll();
[$w, $p] = $scope === 'own' ? ['(x.collector_user_id = ? OR x.created_by = ? OR x.posted_by = ? OR (x.branch_id = ? AND x.status IN (\'initiated\',\'approved\')))', [$me['id'], $me['id'], $me['id'], $till !== null && can('remittances.create') ? $till['branch_id'] : 0]] : branch_filter($scope, 'x.branch_id');
$list = static fn(string $where, string $tail) => q("SELECT x.*, u.full_name AS collector, b.name AS branch, v.full_name AS poster, o.full_name AS reviewer FROM collector_remittances x JOIN users u ON u.tenant_id = x.tenant_id AND u.id = x.collector_user_id JOIN branches b ON b.tenant_id = x.tenant_id AND b.id = x.branch_id LEFT JOIN users v ON v.tenant_id = x.tenant_id AND v.id = x.posted_by LEFT JOIN users o ON o.tenant_id = x.tenant_id AND o.id = x.approved_by WHERE x.tenant_id = ? AND $w AND $where ORDER BY x.id $tail", [$t, ...$p])->fetchAll();
$waiting = $list("x.status IN ('initiated','pending_approval','approved')", ''); $past = $list("x.status IN ('posted','cancelled') AND x.reversal_of_id IS NULL", 'DESC LIMIT 40');
$held = $scope === 'own' ? [] : (function () use ($t, $scope): array { [$w, $p] = branch_filter($scope, 'c.branch_id'); return q("SELECT c.*, u.full_name, u.status AS staff_status, b.name AS branch, (SELECT GROUP_CONCAT(r.name ORDER BY r.name SEPARATOR ', ') FROM collector_assignments z JOIN collection_routes r ON r.tenant_id = z.tenant_id AND r.id = z.route_id WHERE z.tenant_id = c.tenant_id AND z.cash_account_id = c.id AND z.assigned_to IS NULL) AS routes, (SELECT MAX(x.txn_date) FROM collector_remittances x WHERE x.tenant_id = c.tenant_id AND x.from_cash_account_id = c.id AND x.status = 'posted' AND x.reversal_of_id IS NULL) AS last_on FROM cash_accounts c JOIN users u ON u.tenant_id = c.tenant_id AND u.id = c.custodian_user_id JOIN branches b ON b.tenant_id = c.tenant_id AND b.id = c.branch_id WHERE c.tenant_id = ? AND c.cash_type = 'collector' AND $w ORDER BY c.balance DESC, u.full_name", [$t, ...$p])->fetchAll(); })();
$busy = array_column($waiting, null, 'from_cash_account_id'); $form = static fn(array $c, string $do) => post_form($do, '<input type="hidden" name="row" value="' . $c['id'] . '"><div class="k-grid">' . field('amount', "Cash counted ($cur)", '', 'text', ['required' => true, 'inputmode' => 'decimal', 'maxlength' => 20, 'suffix' => $c['id']]) . field('reason', 'If it differs from the records, explain why', '', 'text', ['maxlength' => 500, 'suffix' => $c['id']]) . '</div>', 'Hand over');
page_start('Collector cash', 'Business date ' . show_date($set['business_date']) . '.');
?>
<?php foreach ($mine as $c): $x = $busy[$c['id']] ?? null; if ($x === null && bccomp($c['balance'], '0', 4) === 0 && count($mine) > 1) { continue; } ?><section class="k-panel"><div class="k-panel-head"><div><h2>My collection cash</h2><p class="k-balance"><?= e(money($c['balance'], $cur)) ?></p><small><?= e($c['branch']) ?>, limit <?= e(money($c['max_balance'], $cur)) ?></small></div></div><?php if ($x !== null): ?><p><?= $x['status'] === 'pending_approval' ? 'You counted ' . e(money($x['amount'], $cur)) . '. A supervisor must review the difference of ' . e(money($x['difference'], $cur)) . ' first.' : 'Take ' . e(money($x['amount'], $cur)) . ' to a teller, who counts it with you.' ?></p><?= $live ? post_form('cancel', '<input type="hidden" name="row" value="' . $x['id'] . '">', 'Cancel handover', 'Cancel this handover? The cash stays with you.', 'btn-outline-secondary') : '' ?><?php elseif (bccomp($c['balance'], '0', 4) === 0): ?><p class="k-empty">You hold no cash to hand over.</p><?php elseif ($live && can('remittances.create')): ?><p>Hand over everything you hold. Collecting stops until a teller has received it.</p><?= $form($c, 'hand') ?><?php endif; ?></section><?php endforeach; ?>
<?php $review = array_filter($waiting, static fn($x) => $x['status'] === 'pending_approval' && $at('remittances.approve', (int) $x['branch_id'])); foreach ($review as $x): ?><section class="k-panel k-panel-note"><h2><?= e($x['collector']) ?>: <?= bccomp($x['difference'], '0', 4) < 0 ? 'cash is short' : 'too much cash' ?></h2><dl class="k-facts mb-3"><dt>Handover and branch</dt><dd><?= e($x['reference'] . ', ' . $x['branch']) ?></dd><dt>Records show</dt><dd><?= e(money($x['expected_amount'], $cur)) ?></dd><dt>Collector counted</dt><dd><?= e(money($x['amount'], $cur)) ?></dd><dt>Difference</dt><dd><strong><?= e(money($x['difference'], $cur)) ?></strong></dd><dt>Collector's reason</dt><dd><?= e($x['difference_reason']) ?></dd></dl>
<?php if ($live && !in_array((int) $me['id'], [(int) $x['collector_user_id'], (int) $x['created_by']], true)): ?><form method="post"><?= csrf_field() ?><input type="hidden" name="row" value="<?= $x['id'] ?>"><?= field('reason', 'What you found', '', 'text', ['required' => true, 'maxlength' => 500, 'suffix' => 'r' . $x['id']]) ?><div class="k-actions"><button class="btn btn-primary" name="do" value="accept">Accept difference</button><button class="btn btn-outline-secondary" name="do" value="refuse">Send back to count again</button></div></form><?php else: ?><p class="mb-0">Someone else must review this.</p><?php endif; ?></section><?php endforeach; ?>
<?php $open = array_filter($waiting, static fn($x) => (int) $x['collector_user_id'] !== (int) $me['id']); if ($open !== [] || $till !== null): ?><section class="k-panel"><h2>Waiting for a teller</h2><?php if ($open === []): ?><p class="k-empty">Nobody is waiting to hand over cash.</p><?php else: ?><div class="table-responsive"><table class="table"><thead><tr><th>Handover</th><th>Collector</th><th>Status</th><th></th></tr></thead><tbody><?php foreach ($open as $x): ?><tr><td><?= e($x['reference']) ?><br><small><?= e($x['branch']) ?></small></td><td><?= e($x['collector']) ?></td><td><?= $x['status'] === 'pending_approval' ? 'Difference to review' : 'Ready to receive' ?></td><td><?php if ($live && $till !== null && can('remittances.create') && (int) $till['branch_id'] === (int) $x['branch_id'] && $x['status'] !== 'pending_approval'): ?><?= post_form('receive', '<input type="hidden" name="row" value="' . $x['id'] . '">' . field('counted', "Cash you counted ($cur)", '', 'text', ['required' => true, 'inputmode' => 'decimal', 'maxlength' => 20, 'suffix' => 'c' . $x['id']]), 'Receive into my till', '', 'btn-sm btn-primary') ?><?php elseif ($at('remittances.view', (int) $x['branch_id'])): ?><?= e(money($x['amount'], $cur)) ?><?php endif; ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section><?php endif; ?>
<?php if ($scope !== 'own'): ?><section class="k-panel" data-find="Find a collector"><h2>Held by collectors</h2><?php if ($held === []): ?><p class="k-empty">Nobody collects yet. Choose a collector on a route first.</p><?php else: ?><div class="table-responsive"><table class="table"><thead><tr><th>Collector</th><th>Routes now</th><th>Last handover</th><th class="k-num">Limit (<?= e($cur) ?>)</th><th class="k-num">Holds (<?= e($cur) ?>)</th></tr></thead><tbody><?php foreach ($held as $c): ?><tr><td><?= e($c['full_name']) ?><?= $c['staff_status'] !== 'active' ? ' ' . badge($c['staff_status']) : '' ?><br><small><?= e($c['branch']) ?></small><?php if ($live && $at('remittances.approve', (int) $c['branch_id']) && (int) $c['custodian_user_id'] !== (int) $me['id'] && bccomp($c['balance'], '0', 4) > 0 && !isset($busy[$c['id']])): ?><details><summary>Hand over for this collector</summary><p>Use this only when the collector cannot do it, for example because they are absent.</p><?= $form($c, 'hand_for') ?></details><?php endif; ?></td><td><?= e($c['routes'] ?? 'None') ?></td><td><?= e(show_date($c['last_on'])) ?></td><td class="k-num"><?= e(money($c['max_balance'])) ?></td><td class="k-num"><?= e(money($c['balance'])) ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section><?php endif; ?>
<section class="k-panel"><h2>Recent handovers</h2><?php if ($past === []): ?><p class="k-empty">None yet.</p><?php else: ?><div class="table-responsive"><table class="table"><thead><tr><th>Date</th><th>Handover</th><th>Collector</th><th>Status</th><th class="k-num">Records (<?= e($cur) ?>)</th><th class="k-num">Received (<?= e($cur) ?>)</th><th class="k-num">Difference</th></tr></thead><tbody><?php foreach ($past as $x): $done = $x['status'] !== 'cancelled'; ?><tr><td><?= e(show_date($x['txn_date'])) ?></td><td><?php if ($done): ?><a href="susu_receipt.php?ref=<?= e($x['reference']) ?>"><?= e($x['reference']) ?></a><?php else: ?><?= e($x['reference']) ?><?php endif; ?></td><td><?= e($x['collector']) ?></td><td><?= $x['status'] === 'posted' ? 'Received by ' . e($x['poster']) : badge($x['status']) ?><?= !$done && $x['notes'] !== null ? '<br><small>' . e($x['notes']) . '</small>' : '' ?></td><td class="k-num"><?= e(money($x['expected_amount'])) ?></td><td class="k-num"><?= $done ? e(money($x['amount'])) : '-' ?></td><td class="k-num"><?= e(money($x['difference'])) ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section>
<?php
page_end();

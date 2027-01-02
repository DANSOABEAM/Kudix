<?php
declare(strict_types=1);
/**
 * KUDIX MICRO BANKING: tenant/customer.php
 * Customer profile: details, KYC, documents, notes, status and linked accounts.
 * Permission: customers.view, then one permission for each action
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

// KUDIX:BLOCK UPLOAD START
// Secure uploads. Files are stored outside the web root and served only by download.php.

const KUDIX_UPLOAD_TYPES = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'application/pdf' => 'pdf'];

/** Checks content, not the name or type claimed by the browser. Returns [mime, safe bytes]. */
function validate_upload(string $path, array $allowed, int $maxBytes): array
{
    $size = filesize($path);
    if ($size === false || $size === 0) { throw new DomainException('The file is empty.'); }
    if ($size > $maxBytes) { throw new DomainException('The file is larger than ' . round($maxBytes / 1048576, 1) . ' MB.'); }
    $mime = (string) (new finfo(FILEINFO_MIME_TYPE))->file($path);
    if (!isset(KUDIX_UPLOAD_TYPES[$mime]) || !in_array($mime, $allowed, true)) { throw new DomainException('This file type is not accepted.'); }
    $bytes = (string) file_get_contents($path);
    if ($mime === 'application/pdf') {
        if (!str_starts_with($bytes, '%PDF-') || !str_contains(substr($bytes, -2048), '%%EOF')) { throw new DomainException('The PDF is damaged or incomplete.'); }
        if (preg_match('~/(JavaScript|JS|Launch|EmbeddedFile|OpenAction)\b~', $bytes)) { throw new DomainException('PDFs with scripts, attachments or automatic actions are not accepted.'); }
        return [$mime, $bytes];
    }
    // Images are redrawn, which removes hidden content and location data. A server without the gd extension keeps only the parts that draw the picture.
    $info = @getimagesize($path);
    if ($info === false || $info[0] < 1 || $info[1] < 1 || $info[0] * $info[1] > 40000000) { throw new DomainException('The image is damaged or too large.'); }
    if (!function_exists('imagecreatefromstring')) { return [$mime, $mime === 'image/png' ? clean_png($bytes) : clean_jpeg($bytes)]; }
    $img = @imagecreatefromstring($bytes);
    if ($img === false) { throw new DomainException('The image is damaged.'); }
    if ($mime === 'image/jpeg' && ($turn = [3 => 180, 6 => 270, 8 => 90][photo_turn($bytes)] ?? 0) !== 0) { $img = imagerotate($img, $turn, 0); }
    ob_start();
    if ($mime === 'image/png') { imagesavealpha($img, true); imagepng($img, null, 6); } else { imagejpeg($img, null, 88); }
    return [$mime, (string) ob_get_clean()];
}
/** Rebuilds a PNG from the parts that draw it. Texts, dates, profiles and anything after the picture are left out, and the pixels must fit the stated size exactly. */
function clean_png(string $bytes): string
{
    $bad = static fn(): never => throw new DomainException('The image is damaged. Save it again as PNG or JPG and try once more.');
    if (!str_starts_with($bytes, "\x89PNG\r\n\x1a\n")) { $bad(); } $at = 8; $size = strlen($bytes); $head = null; $data = ''; $parts = []; $end = false;
    while (!$end && $at + 12 <= $size) {
        $n = unpack('N', $bytes, $at)[1]; $type = substr($bytes, $at + 4, 4); if ($n > $size - $at - 12) { $bad(); } $body = substr($bytes, $at + 8, $n);
        if (unpack('N', $bytes, $at + 8 + $n)[1] !== crc32($type . $body) || ($head === null) !== ($type === 'IHDR')) { $bad(); } $at += 12 + $n;
        if ($type === 'IHDR') { if ($n !== 13) { $bad(); } $head = $body; } elseif ($type === 'IDAT') { $data .= $body; } elseif ($type === 'IEND') { $end = true; }
        elseif ($type === 'PLTE' || $type === 'tRNS') { if ($data !== '' || isset($parts[$type]) || $n < 1 || $n > ($type === 'PLTE' ? 768 : 256) || ($type === 'PLTE' && $n % 3 !== 0)) { $bad(); } $parts[$type] = $body; }
        elseif (ctype_upper($type[0])) { $bad(); }
    }
    if (!$end || $head === null || $data === '') { $bad(); } $h = unpack('Nw/Nh/Cbits/Ccolor/Cpack/Cfilter/Clace', $head); $channels = [0 => 1, 2 => 3, 3 => 1, 4 => 2, 6 => 4][$h['color']] ?? 0; $depths = [0 => [1, 2, 4, 8, 16], 2 => [8, 16], 3 => [1, 2, 4, 8], 4 => [8, 16], 6 => [8, 16]][$h['color']] ?? [];
    if ($h['w'] < 1 || $h['h'] < 1 || $h['w'] * $h['h'] > 40000000 || !in_array($h['bits'], $depths, true) || $h['pack'] !== 0 || $h['filter'] !== 0 || $h['lace'] > 1 || ($h['color'] === 3 && !isset($parts['PLTE']))) { $bad(); } if (in_array($h['color'], [0, 4], true)) { unset($parts['PLTE']); } if ($h['color'] > 3) { unset($parts['tRNS']); }
    $rows = static fn(int $w, int $r): int => $w > 0 && $r > 0 ? $r * (1 + intdiv($w * $channels * $h['bits'] + 7, 8)) : 0; $want = 0;
    foreach ($h['lace'] === 0 ? [[0, 0, 1, 1]] : [[0, 0, 8, 8], [4, 0, 8, 8], [0, 4, 4, 8], [2, 0, 4, 4], [0, 2, 2, 4], [1, 0, 2, 2], [0, 1, 1, 2]] as [$x, $y, $dx, $dy]) { $want += $rows(intdiv($h['w'] - $x + $dx - 1, $dx), intdiv($h['h'] - $y + $dy - 1, $dy)); }
    // Unpacked piece by piece, so that a small file that claims to be huge cannot fill the memory.
    $z = inflate_init(ZLIB_ENCODING_DEFLATE); $got = 0; foreach (str_split($data, 8192) as $piece) { $out = @inflate_add($z, $piece); if ($out === false) { $bad(); } $got += strlen($out); if ($got > $want) { $bad(); } if (inflate_get_status($z) === ZLIB_STREAM_END) { break; } }
    if ($got !== $want || inflate_get_status($z) !== ZLIB_STREAM_END) { $bad(); } $data = substr($data, 0, inflate_get_read_len($z));
    $part = static fn(string $type, string $body): string => pack('N', strlen($body)) . $type . $body . pack('N', crc32($type . $body));
    return "\x89PNG\r\n\x1a\n" . $part('IHDR', $head) . (isset($parts['PLTE']) ? $part('PLTE', $parts['PLTE']) : '') . (isset($parts['tRNS']) ? $part('tRNS', $parts['tRNS']) : '') . $part('IDAT', $data) . $part('IEND', '');
}
/** Rebuilds a JPG from the parts that draw it. Location, camera, comments, small copies and anything after the picture are left out. Only how the phone was held is kept. */
function clean_jpeg(string $bytes): string
{
    $bad = static fn(): never => throw new DomainException('The image is damaged. Save it again as PNG or JPG and try once more.');
    if (!str_starts_with($bytes, "\xFF\xD8\xFF")) { $bad(); } $size = strlen($bytes); $at = 2; $out = ''; $frame = null; $scans = 0; $tables = 0; $done = false;
    while (!$done) {
        while ($at < $size && $bytes[$at] === "\xFF" && $at + 1 < $size && $bytes[$at + 1] === "\xFF") { $at++; } if ($at + 2 > $size || $bytes[$at] !== "\xFF") { $bad(); } $mark = ord($bytes[$at + 1]); $at += 2;
        if ($mark === 0xD9) { $done = true; break; } if ($at + 2 > $size) { $bad(); } $n = unpack('n', $bytes, $at)[1]; if ($n < 2 || $at + $n > $size) { $bad(); } $body = substr($bytes, $at + 2, $n - 2); $at += $n;
        if ($mark >= 0xE0 && $mark <= 0xEF || $mark === 0xFE) { if ($mark === 0xEE && str_starts_with($body, 'Adobe') && strlen($body) >= 12) { $out .= "\xFF\xEE\x00\x0E" . substr($body, 0, 12); } continue; }
        if (in_array($mark, [0xC0, 0xC1, 0xC2], true)) { if ($frame !== null || strlen($body) < 6) { $bad(); } $frame = unpack('Cbits/nh/nw/Cparts', $body); if ($frame['bits'] !== 8 || $frame['w'] < 1 || $frame['h'] < 1 || $frame['w'] * $frame['h'] > 40000000 || !in_array($frame['parts'], [1, 3, 4], true) || strlen($body) !== 6 + 3 * $frame['parts']) { $bad(); } }
        elseif (!in_array($mark, [0xDB, 0xC4, 0xDD, 0xDA], true) || ($mark === 0xDD && $n !== 4)) { $bad(); } $tables += $mark === 0xDB || $mark === 0xC4 ? 1 : 0;
        $out .= "\xFF" . chr($mark) . pack('n', $n) . $body;
        if ($mark === 0xDA) {
            if ($frame === null || $tables < 1 || ++$scans > 200) { $bad(); }
            // The packed pixels end at the first marker that is not part of them.
            $to = $at; do { $to = strpos($bytes, "\xFF", $to); if ($to === false || $to + 1 >= $size) { $bad(); } $x = ord($bytes[$to + 1]); $inside = $x === 0 || ($x >= 0xD0 && $x <= 0xD7); $to += $inside ? 2 : 0; } while ($inside);
            if ($to === $at) { $bad(); } $out .= substr($bytes, $at, $to - $at); $at = $to;
        }
    }
    if ($scans < 1) { $bad(); } $turn = photo_turn($bytes);
    return "\xFF\xD8" . (in_array($turn, [3, 6, 8], true) ? "\xFF\xE1\x00\x22Exif\0\0MM\0\x2A\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0" . chr($turn) . "\0\0\0\0\0\0" : '') . $out . "\xFF\xD9";
}
/** How a phone was held: 1 upright, 3 upside down, 6 or 8 on its side. Redrawing removes this note, so the picture itself is turned. */
function photo_turn(string $jpeg): int
{
    $at = strpos(substr($jpeg, 0, 65536), "Exif\0\0"); if ($at === false) { return 1; }
    $x = substr($jpeg, $at + 6, 4096); $big = str_starts_with($x, 'MM'); if (strlen($x) < 14 || (!$big && !str_starts_with($x, 'II'))) { return 1; }
    $two = static fn(int $o): int => strlen($x) >= $o + 2 ? unpack($big ? 'n' : 'v', $x, $o)[1] : 0; $start = unpack($big ? 'N' : 'V', $x, 4)[1]; if ($start > 4000) { return 1; }
    for ($n = 0, $all = min(60, $two($start)); $n < $all; $n++) { if ($two($start + 2 + $n * 12) === 0x0112) { return $two($start + 10 + $n * 12); } }
    return 1;
}
/** Whether a form came with a chosen file. */
function file_chosen(string $name): bool { return is_array($_FILES[$name] ?? null) && ($_FILES[$name]['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE; }
/** Stores a logo for an institution, inside its own folder. */
function store_logo(int $tenantId): string { return store_upload($_FILES['logo'], $tenantId, 'logo', ['image/png', 'image/jpeg'], 2097152)['storage_path']; }
/** Removes a stored file and its small copy. */
function drop_upload(?string $path): void { foreach ($path === null ? [] : [$path, $path . '.small'] as $p) { if (is_file(KUDIX_PRIVATE_DIR . '/uploads/' . $p)) { @unlink(KUDIX_PRIVATE_DIR . '/uploads/' . $p); } } }
/** Stores one uploaded file and returns its details for the database. */
function store_upload(array $file, int $tenantId, string $folder, array $allowed, int $maxBytes): array
{
    if (($file['error'] ?? null) !== UPLOAD_ERR_OK || !is_string($file['tmp_name'] ?? null) || !is_uploaded_file($file['tmp_name'])) { throw new DomainException('The file did not upload. Please choose it again.'); }
    if (!preg_match('/^[a-z_]{1,40}$/', $folder)) { throw new InvalidArgumentException('Invalid upload folder'); }
    [$mime, $bytes] = validate_upload($file['tmp_name'], $allowed, $maxBytes);
    $relative = "t$tenantId/$folder/" . bin2hex(random_bytes(16)) . '.' . KUDIX_UPLOAD_TYPES[$mime];
    $full = KUDIX_PRIVATE_DIR . '/uploads/' . $relative;
    if (!is_dir(dirname($full)) && !@mkdir(dirname($full), 0700, true) && !is_dir(dirname($full))) { throw new RuntimeException('Upload folder is not writable'); }
    if (file_put_contents($full, $bytes, LOCK_EX) !== strlen($bytes)) { throw new RuntimeException('Upload could not be saved'); }
    return ['storage_path' => $relative, 'original_name' => mb_substr(basename(mb_scrub((string) $file['name'], 'UTF-8')), 0, 255), 'mime_type' => $mime, 'size_bytes' => strlen($bytes), 'sha256' => hash('sha256', $bytes)];
}
// KUDIX:BLOCK UPLOAD END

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

// KUDIX:BLOCK PAYOUT START
// Who may pay out an approved loan, and the way to it wherever the loan is listed. loan.php checks everything again when it pays.

/** The staff who may pay out this loan now: [user => name]. Not the person who approved it, nor who applied unless the rules allow it, nor the borrower. */
function loan_payers(int $t, array $l): array
{
    static $set = null, $may = []; $set ??= one('SELECT business_date, allow_self_approval, self_approval_max FROM tenant_settings WHERE tenant_id = ?', [$t]); $b = (int) $l['branch_id']; $ids = $may[$b] ??= holders($t, ['loans.disburse'], $b); if ($ids === []) { return []; }
    if (!($set['allow_self_approval'] && bccomp($l['principal_amount'], (string) $set['self_approval_max'], 4) <= 0)) {
        $not = [(int) q("SELECT decided_by FROM loan_approvals WHERE tenant_id = ? AND loan_application_id = ? AND decision = 'approved' ORDER BY id DESC LIMIT 1", [$t, $l['loan_application_id']])->fetchColumn()];
        if (policy($t, 'loan.payout_by_applicant', (string) $set['business_date']) !== '1') { $not[] = (int) q('SELECT created_by FROM loan_applications WHERE tenant_id = ? AND id = ?', [$t, $l['loan_application_id']])->fetchColumn(); }
        $ids = array_values(array_diff($ids, $not)); if ($ids === []) { return []; }
    }
    return array_column(q('SELECT u.id, u.full_name FROM users u JOIN customers c ON c.tenant_id = u.tenant_id AND c.id = ? WHERE u.tenant_id = ? AND u.id IN (' . implode(',', $ids) . ') AND NOT (COALESCE(u.phone IN (c.phone, c.alt_phone), 0) OR COALESCE(u.email = c.email, 0)) ORDER BY u.full_name', [$l['customer_id'], $t])->fetchAll(), 'full_name', 'id');
}
/** Where the money for loans of a branch can come from: [value => label]. The own till, a vault for whoever also moves or approves cash, and the bank accounts. */
function payout_sources(int $t, int $branch, ?array $teller): array
{
    $o = $teller !== null && bccomp((string) ($teller['withdrawal_limit'] ?? '1'), '0', 4) > 0 ? ['cash' => 'Cash from my till'] : []; $wide = static fn(string $p): bool => ($s = $GLOBALS['kudixAccount']['permissions'][$p] ?? null) === 'tenant' || ($s === 'branch' && in_array($branch, my_branches(), true));
    if ($wide('cash.transfer') || $wide('cash.approve')) { foreach (q("SELECT id, name, balance, currency FROM cash_accounts WHERE tenant_id = ? AND branch_id = ? AND cash_type = 'vault' AND is_active = 1 ORDER BY name", [$t, $branch]) as $v) { $o['vault:' . $v['id']] = 'Cash from ' . $v['name'] . ', holds ' . money($v['balance'], $v['currency']); } }
    foreach (q('SELECT id, bank_name, account_number FROM bank_accounts WHERE tenant_id = ? AND is_active = 1 AND (branch_id IS NULL OR branch_id = ?) ORDER BY bank_name, id', [$t, $branch]) as $b) { $o['bank:' . $b['id']] = 'Bank transfer from ' . $b['bank_name'] . ' ' . mask_account($b['account_number']); }
    return isset($b) ? $o : $o + ['bank' => 'Bank transfer'];
}
/** Reads the chosen source. Returns [method, till or locked vault or null, bank account ID]. Call it inside the transaction, before the loan is locked. */
function payout_from(int $t, array $day, int $branch, ?array $teller, string $choice): array
{
    if ($choice === 'savings') { return ['savings', null, 0]; } if ($choice === 'cash') { return ['cash', my_till($t, $day), 0]; } if ($choice === 'bank') { return ['bank', null, 0]; }
    need(isset(payout_sources($t, $branch, $teller)[$choice]), 'Choose where the money comes from.'); [$kind, $id] = explode(':', $choice . ':');
    return $kind === 'vault' ? ['cash', ['cash' => lock_cash($t, (int) $id), 'session' => null, 'teller' => null], 0] : ['bank', null, (int) $id];
}
/** Who can do it, in words: up to four names, for more people their roles. */
function payer_names(int $t, array $who): string
{
    if ($who === []) { return 'nobody yet. Ask the General Manager'; } if (count($who) <= 4) { return implode(', ', $who); }
    $roles = q('SELECT DISTINCT o.name FROM user_roles r JOIN roles o ON o.tenant_id = r.tenant_id AND o.id = r.role_id AND o.is_active = 1 JOIN role_permissions x ON x.tenant_id = o.tenant_id AND x.role_id = o.id JOIN permissions p ON p.id = x.permission_id AND p.code = \'loans.disburse\' WHERE r.tenant_id = ? AND r.user_id IN (' . implode(',', array_map('intval', array_keys($who))) . ') ORDER BY o.name', [$t])->fetchAll(PDO::FETCH_COLUMN);
    return 'any other ' . implode(' or ', array_map('mb_strtolower', $roles));
}
/** For a loan that waits to be paid out: the button, or who can do it. */
function payout_way(int $t, array $l): string
{
    if ($l['status'] !== 'pending_disbursement') { return ''; } $who = loan_payers($t, $l);
    return isset($who[(int) $GLOBALS['kudixAccount']['id']]) ? '<a class="btn btn-primary btn-sm" href="loan.php?id=' . (int) $l['id'] . '#payout">Pay out</a>' : '<small>Can pay it out: ' . e(payer_names($t, $who)) . '</small>';
}
// KUDIX:BLOCK PAYOUT END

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

// KUDIX:BLOCK GFCHECK START
// Whether a customer has enough in the guaranteed fund for a loan. Shown in red or green wherever a customer is found.
// The loan pages check the exact amount again before they save or submit anything.

/** Loan products that can be used now, with the branches they are kept to. */
function loan_offers(int $t): array
{
    $only = []; foreach (q('SELECT loan_product_id, branch_id FROM product_branches WHERE tenant_id = ? AND loan_product_id IS NOT NULL', [$t]) as $r) { $only[(int) $r['loan_product_id']][] = (int) $r['branch_id']; }
    return array_map(static fn($p) => $p + ['only' => $only[(int) $p['id']] ?? []], array_column(q('SELECT p.* FROM loan_products p WHERE p.tenant_id = ? AND p.is_active = 1 AND EXISTS (SELECT 1 FROM loan_product_stages s WHERE s.tenant_id = p.tenant_id AND s.loan_product_id = p.id) ORDER BY p.name', [$t])->fetchAll(), null, 'id'));
}
/** The products for this kind of customer in this branch. */
function offers_for(array $offers, string $type, int $branch): array { $kind = in_array($type, ['joint', 'group'], true) ? 'group' : $type; return array_filter($offers, static fn($p) => ($p['loan_type'] === 'other' || $p['loan_type'] === $kind) && ($p['only'] === [] || in_array($branch, $p['only'], true))); }
/**
 * What the guaranteed fund of each customer can carry, by customer id. 'state' is one of:
 *   good  the free guaranteed fund covers a loan, up to 'most'
 *   held  the guaranteed fund is enough for the loan the customer has, but not for another one
 *   low   the guaranteed fund is below the percentage: no loan
 *   group a group: every member keeps a guaranteed fund of their own
 *   full  the customer has as many loans as anyone may have at once: no loan, whatever is in the guaranteed fund
 * 'most' is null when a product asks for no guaranteed fund. 'needed' is what the loans in progress need.
 */
function gf_checks(int $t, array $ids): array
{
    $ids = array_values(array_unique(array_map('intval', $ids))); if ($ids === []) { return []; } $offers = loan_offers($t); $out = [];
    $rows = q("SELECT c.id, c.customer_type, c.branch_id, a.account_number, a.status, COALESCE(a.ledger_balance, 0) AS balance, IF(a.status = 'active', GREATEST(a.ledger_balance - a.hold_amount, 0), 0) AS free,
        (SELECT COALESCE(SUM(x.gf_required), 0) FROM loan_applications x LEFT JOIN loans l ON l.tenant_id = x.tenant_id AND l.loan_application_id = x.id WHERE x.tenant_id = c.tenant_id AND x.customer_id = c.id AND (x.status IN ('submitted','in_review','approved') OR l.status IN ('pending_disbursement','active','in_arrears'))) AS needed
        FROM customers c LEFT JOIN savings_accounts a ON a.tenant_id = c.tenant_id AND a.customer_id = c.id AND a.savings_product_id IN (SELECT p.id FROM savings_products p WHERE p.tenant_id = c.tenant_id AND p.is_guarantee_fund = 1)
        WHERE c.tenant_id = ? AND c.id IN (" . implode(',', array_fill(0, count($ids), '?')) . ") ORDER BY a.status = 'closed' DESC, a.id DESC", [$t, ...$ids])->fetchAll();
    $has = loan_places($t, $ids);
    foreach ($rows as $r) {
        $most = $share = null; $any = false;
        foreach (offers_for($offers, $r['customer_type'], (int) $r['branch_id']) as $p) {
            if ($p['gf_percent'] === null) { continue; } if ($share === null || bccomp($p['gf_percent'], $share, 6) < 0) { $share = (string) $p['gf_percent']; }
            if (bccomp($p['gf_percent'], '0', 6) === 0) { $any = true; continue; } $can = bcdiv(bcmul($r['free'], '100', 6), $p['gf_percent'], 2); if (bccomp($can, '0', 4) > 0 && ($most === null || bccomp($can, $most, 4) > 0)) { $most = $can; }
        }
        $covered = bccomp($r['needed'], '0', 4) > 0 && bccomp($r['balance'], $r['needed'], 4) >= 0; $places = $has[(int) $r['id']] ?? []; $state = $r['customer_type'] === 'group' && gf_only() && bccomp($r['needed'], '0', 4) === 0 ? 'group' : (count($places) >= LOANS_AT_ONCE ? 'full' : ($any || $most !== null ? 'good' : ($covered ? 'held' : 'low'))); $share = $share === null ? null : rtrim(rtrim(bcadd($share, '0', 2), '0'), '.') . '%';
        $out[(int) $r['id']] = ['state' => $state, 'balance' => $r['balance'], 'free' => $r['free'], 'needed' => $r['needed'], 'covered' => $covered, 'places' => $places, 'most' => $any ? null : $most, 'share' => $share, 'account' => $r['status'] === 'active' ? $r['account_number'] : null,
            'says' => match (true) { $state === 'group' => 'Each member has their own', $state === 'full' => (str_starts_with($places[0], 'application') ? 'Has an application' : 'Has a loan') . ', no new one', $state === 'good' => $any ? 'A loan is allowed' : 'Loan up to ' . money($most), $state === 'held' => 'Held for a loan', $r['account_number'] === null => 'No guaranteed fund account', $share === null => 'No loan product ready', default => "Below $share, no loan" }];
    }
    return $out;
}
function gf_colour(array $g): string { return $g['state'] === 'low' || ($g['state'] === 'full' && !$g['covered']) ? 'k-bad' : 'k-good'; }
/** The guaranteed fund balance in red or green, with what it means. */
function gf_cell(?array $g): string { return $g === null ? '-' : '<span class="k-gf ' . gf_colour($g) . '"><strong>' . e(money($g['balance'])) . '</strong><small>' . e($g['says']) . '</small></span>'; }
/** For pick_customer(): the guaranteed fund beside each customer. $strict is for a page that may be used only with enough guaranteed fund. */
function gf_column(int $t, bool $strict = false): callable
{
    return static function (array $rows) use ($t, $strict): array { $pay = can('savings_transactions.deposit'); return ['Guaranteed fund balance', array_map(static fn($g) => [gf_cell($g), !$strict || in_array($g['state'], ['good', 'group'], true) ? null : ($g['state'] !== 'full' && $pay && $g['account'] !== null ? '<a class="btn btn-sm btn-outline-danger" href="take_deposit.php?number=' . e($g['account']) . '">Take guaranteed fund deposit</a>' : '<span class="k-bad">No loan yet</span>')], gf_checks($t, array_column($rows, 'id')))]; };
}
/** Says why there is no loan. */
function gf_refusal(array $g, string $currency): string
{
    if ($g['state'] === 'full') { return loan_limit_text($g['places']); } if ($g['account'] === null) { return 'No loan can be processed. This customer has no guaranteed fund account that can be used.'; } if ($g['share'] === null) { return 'No loan can be processed. No loan product with a guaranteed fund percentage fits this customer.'; }
    return $g['state'] === 'held' ? 'No new loan can be processed. The guaranteed fund of ' . money($g['balance'], $currency) . ' is held for the loan this customer already has. Another loan needs its own ' . $g['share'] . '.' : 'No loan can be processed. The free guaranteed fund is ' . money($g['free'], $currency) . ', below ' . $g['share'] . ' of any loan.';
}
// KUDIX:BLOCK GFCHECK END

// KUDIX:BLOCK LOANFEES START
// The processing and application fee. The customer, or the group, pays it into the loan repayment account before a loan is applied for. Nothing is taken from the loan.
// It is income when it is received. An application uses it up when it is sent for approval: a fee is good for one application. A draft, or an application that is
// withdrawn or returned, lets it go again. One that is refused keeps it.

/** Whether this institution asks for the fee before the application: with the three roles always, otherwise when a loan product says so. */
function fee_first(int $t): bool
{
    static $is = []; return $is[$t] ??= gf_only() || (bool) q("SELECT EXISTS (SELECT 1 FROM fee_definitions WHERE tenant_id = ? AND collection = 'before_application' AND is_active = 1)", [$t])->fetchColumn();
}
/** What was paid and is not used by an application yet. */
function fee_left(int $t, int $customer): string
{
    return bcadd((string) q("SELECT (SELECT COALESCE(SUM(amount),0) FROM loan_fee_payments WHERE tenant_id = ? AND customer_id = ? AND status = 'posted' AND reversal_of_id IS NULL) - (SELECT COALESCE(SUM(fee_used),0) FROM loan_applications WHERE tenant_id = ? AND customer_id = ? AND group_loan_id IS NULL) - (SELECT COALESCE(SUM(fee_used),0) FROM group_loans WHERE tenant_id = ? AND customer_id = ?)", [$t, $customer, $t, $customer, $t, $customer])->fetchColumn(), '0', 4);
}
/** The fee for a loan of this amount. 0 when the product names none. */
function fee_needed(int $t, array $product, string $amount, string $date, int $dec): string { return bcadd(fees_total(loan_terms($t, $product, $amount, $date, $dec), 'before_application'), '0', 4); }
/** The fees of a product in words, such as "Processing fee, 2% of the loan". */
function fee_words(int $t, int $product, string $date, string $currency): string
{
    $r = []; foreach (q("SELECT * FROM fee_definitions WHERE tenant_id = ? AND loan_product_id = ? AND collection = 'before_application' AND is_active = 1 AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) ORDER BY id", [$t, $product, $date, $date]) as $f) { $r[] = $f['name'] . ', ' . ($f['calculation'] === 'fixed' ? money($f['amount'], $currency) : (float) $f['rate'] . '% of the loan' . ($f['min_amount'] !== null ? ', at least ' . money($f['min_amount'], $currency) : '') . ($f['max_amount'] !== null ? ', at most ' . money($f['max_amount'], $currency) : '')); }
    return implode('. ', $r);
}
/** What an application uses: [fee needed, fee used]. It stops when the fee was not paid. Call inside attempt(): the customer is locked, so that one fee never serves two applications. */
function take_fee(int $t, int $customer, array $product, string $amount, array $day): array
{
    if (!fee_first($t)) { return [null, '0']; } $dec = (int) $day['currency_decimals']; $need = fee_needed($t, $product, $amount, $day['business_date'], $dec); $any = bccomp($need, '0', 4) === 0; if ($any && !gf_only()) { return ['0', '0']; }
    $c = one('SELECT loan_account_number FROM customers WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $customer]); $left = fee_left($t, $customer);
    need(bccomp($left, '0', 4) > 0 && bccomp($left, $need, 4) >= 0, 'No loan can be processed. The processing and application fee ' . ($any ? 'has not been paid' : 'is ' . money($need, $day['currency']) . ', and ' . money($left, $day['currency']) . ' is paid') . '. Take it on Deposit, into loan repayment account ' . ($c['loan_account_number'] ?? '-') . ', first.');
    return [$need, $any ? $left : $need];
}
/** Receives the fee. In cash through $till, or with $lines from a transfer. Returns the receipt number. */
function post_fee(int $t, array $day, int $customer, string $amount, ?array $till, int $branch, string $note = '', ?array $lines = null): string
{
    $c = one('SELECT * FROM customers WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $customer]); need($c !== null && in_array($c['status'], ['active', 'pending'], true), 'This customer is not active.'); $me = (int) $GLOBALS['kudixAccount']['id']; $home = (int) $c['branch_id']; $date = $day['business_date']; $cur = $day['currency'];
    need(!is_own_customer($t, $me, $customer), 'Staff cannot take money for their own account. Ask a colleague.'); need($day['allow_interbranch'] || $branch === $home, 'Your institution allows transactions only at the customer\'s own branch.'); need(bccomp($amount, '0', 4) > 0, 'Enter the fee.'); need($lines !== null || $till !== null, no_till());
    $ref = tenant_number($t, 'receipt_lf', 'LF-'); $lines ??= [[(int) $till['cash']['branch_id'], (int) $till['cash']['gl_account_id'], $amount, $customer, 'cash_account', (int) $till['cash']['id']]]; $lines[] = [$home, gl_account($t, 'loan.fee_income', $date, $home), neg($amount), $customer, 'loan_income', null];
    $j = post_journal($t, ['branch' => $branch, 'date' => $date, 'currency' => $cur, 'source' => 'loan', 'reference' => $ref, 'description' => 'Processing and application fee ' . $c['loan_account_number'] . ' ' . $c['display_name']], $lines);
    if ($till !== null) { move_cash($t, $till['cash'], $till['session'], 'in', $amount, ['journal' => $j, 'date' => $date, 'type' => 'loan_fee', 'source' => 'loan', 'reference' => $ref, 'customer' => $customer]); }
    q("INSERT INTO loan_fee_payments (tenant_id, branch_id, reference, txn_date, currency, amount, status, journal_entry_id, created_by, posted_by, notes, customer_id, method, teller_session_id) VALUES (?,?,?,?,?,?, 'posted', ?,?,?,?,?,?,?)", [$t, $home, $ref, $date, $cur, $amount, $j, $me, $me, $note ?: null, $customer, $till === null ? 'transfer' : 'cash', $till['session']['id'] ?? null]); $id = (int) $GLOBALS['db']->lastInsertId();
    audit('loan.fee_received', 'success', ['branch_id' => $home, 'target_type' => 'loan_fee_payment', 'target_id' => $id, 'after' => ['receipt' => $ref, 'customer' => $c['customer_number'], 'amount' => $amount, 'journal' => $j]]); return $ref;
}
/** Takes a fee back, as long as no application has used it. $clearing: the ledger account that receives the money when it moves to the right account instead of going out of the till. */
function reverse_fee(int $t, array $day, string $ref, string $reason, int $maker, ?int $approver = null, ?int $clearing = null): string
{
    $r = one('SELECT * FROM loan_fee_payments WHERE tenant_id = ? AND reference = ?', [$t, $ref]); need($r !== null, 'That fee was not found.'); need($clearing !== null || $r['method'] === 'cash', 'This fee came from a transfer. The General Manager can transfer it again.');
    q('SELECT id FROM customers WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $r['customer_id']]); $r = one('SELECT * FROM loan_fee_payments WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $r['id']]); need($r['status'] === 'posted' && $r['reversal_of_id'] === null, 'This fee has already been reversed.'); need(!is_own_customer($t, (int) $GLOBALS['kudixAccount']['id'], (int) $r['customer_id']), 'Staff cannot handle their own entries. Ask a colleague.');
    need(bccomp(fee_left($t, (int) $r['customer_id']), $r['amount'], 4) >= 0, 'A loan application has already used this fee. Withdraw that application first.'); [$new, $j] = $clearing === null ? undo_receipt($t, $day, $r, $reason, $maker, $approver) : clear_receipt($t, $day, $r, $reason, $clearing);
    reverse_loan_row($t, 'loan_fee_payments', ($clearing === null ? [] : ['method' => 'transfer', 'teller_session_id' => null]) + $r, $new, $day['business_date'], $j, $reason, $maker, $approver);
    audit('loan.fee_reversed', 'success', ['branch_id' => $r['branch_id'], 'target_type' => 'loan_fee_payment', 'target_id' => $r['id'], 'reason' => $reason, 'after' => ['receipt' => $ref, 'reversal' => $new, 'amount' => $r['amount'], 'journal' => $j]]); return $new;
}
// KUDIX:BLOCK LOANFEES END

// KUDIX:BLOCK GROUPS START
// Groups. Each member who borrows has a loan of their own: an own amount, an own guaranteed fund and own repayments, all in the member's own accounts.
// The group applies as one, pays the processing and application fee into its own loan repayment account, and gets no new loan while any member still owes.

/** The people in a group now, by customer id, with their guaranteed fund. */
function group_members(int $t, int $group): array
{
    return array_column(q("SELECT m.id AS row_id, m.member_role, m.is_signatory, m.joined_on, c.id, c.display_name, c.customer_number, c.phone, c.status, c.kyc_status, c.loan_account_number, c.branch_id, c.area_id, c.assigned_officer_id, a.id AS gf_id, a.account_number AS gf_number, a.status AS gf_status, COALESCE(a.ledger_balance, 0) AS gf, IF(a.status = 'active', GREATEST(a.ledger_balance - a.hold_amount, 0), 0) AS gf_free
        FROM customer_members m JOIN customers c ON c.tenant_id = m.tenant_id AND c.id = m.member_customer_id LEFT JOIN savings_accounts a ON a.id = (SELECT x.id FROM savings_accounts x JOIN savings_products p ON p.tenant_id = x.tenant_id AND p.id = x.savings_product_id AND p.is_guarantee_fund = 1 WHERE x.tenant_id = c.tenant_id AND x.customer_id = c.id ORDER BY x.status = 'closed', x.id LIMIT 1)
        WHERE m.tenant_id = ? AND m.customer_id = ? AND m.left_on IS NULL ORDER BY c.display_name, c.id", [$t, $group])->fetchAll(), null, 'id');
}
/** Every loan on which these customers still owe money, by customer id. $but leaves out the loans of one group loan. */
function still_owing(int $t, array $ids, string $today, int $but = 0): array
{
    $ids = array_values(array_unique(array_map('intval', $ids))); if ($ids === []) { return []; } $out = [];
    foreach (q("SELECT l.id, l.customer_id, l.loan_number, l.status, l.days_overdue, l.arrears_amount, a.group_loan_id, IF(l.status = 'written_off', (SELECT COALESCE(SUM(w.amount),0) FROM loan_write_offs w WHERE w.tenant_id = l.tenant_id AND w.loan_id = l.id AND w.status = 'posted') - (SELECT COALESCE(SUM(r.amount),0) FROM loan_repayments r WHERE r.tenant_id = l.tenant_id AND r.loan_id = l.id AND r.repayment_type = 'recovery' AND r.status = 'posted' AND r.reversal_of_id IS NULL), l.principal_outstanding + l.interest_outstanding + l.fees_outstanding + l.penalty_outstanding) AS owed,
            IF(l.status = 'written_off', 0, (SELECT COALESCE(SUM(i.principal_due + i.interest_due + i.fees_due + i.penalty_due - i.principal_paid - i.interest_paid - i.fees_paid - i.penalty_paid),0) FROM loan_schedules s JOIN loan_schedule_items i ON i.tenant_id = s.tenant_id AND i.loan_schedule_id = s.id WHERE s.tenant_id = l.tenant_id AND s.loan_id = l.id AND s.is_current = 1 AND i.due_date <= ?)) AS due
        FROM loans l LEFT JOIN loan_applications a ON a.tenant_id = l.tenant_id AND a.id = l.loan_application_id WHERE l.tenant_id = ? AND l.customer_id IN (" . implode(',', $ids) . ") AND l.status IN ('active','in_arrears','written_off') AND NOT (a.group_loan_id <=> ?) ORDER BY l.status = 'written_off', l.id", [$today, $t, $but]) as $l) { if (bccomp($l['owed'], '0', 4) > 0) { $out[(int) $l['customer_id']][] = $l; } }
    return $out;
}
function owing_total(array $loans, string $what = 'owed'): string { $s = '0'; foreach ($loans as $l) { $s = bcadd($s, (string) $l[$what], 4); } return $s; }
/** Why a group cannot get a loan now, in sentences. Empty when it can apply. $but is the group loan being worked on. */
function group_stops(int $t, array $group, array $members, string $today, string $currency, int $but = 0): array
{
    $stop = []; $owes = still_owing($t, [(int) $group['id'], ...array_keys($members)], $today, $but); if (!in_array($group['status'], ['active', 'pending'], true)) { $stop[] = 'This group is ' . $group['status'] . '.'; } if ($members === []) { $stop[] = 'The group has no members yet. Add them first.'; }
    foreach ([(int) $group['id'] => ['display_name' => 'The group itself']] + $members as $id => $m) { if (isset($owes[$id])) { $stop[] = $m['display_name'] . ' still owes ' . money(owing_total($owes[$id]), $currency) . ' on loan ' . implode(', ', array_column($owes[$id], 'loan_number')) . '.'; } }
    foreach (q("SELECT g.id, g.reference, g.status FROM group_loans g WHERE g.tenant_id = ? AND g.customer_id = ? AND g.id <> ? AND (g.status = 'in_review' OR (g.status = 'approved' AND EXISTS (SELECT 1 FROM loan_applications a JOIN loans l ON l.tenant_id = a.tenant_id AND l.loan_application_id = a.id AND l.status = 'pending_disbursement' WHERE a.tenant_id = g.tenant_id AND a.group_loan_id = g.id)))", [$t, $group['id'], $but]) as $g) { $stop[] = 'Group loan ' . $g['reference'] . ' is ' . ($g['status'] === 'in_review' ? 'still waiting for a decision.' : 'approved but not paid out to everyone yet.'); }
    return $stop;
}
/** How groups are doing, by group: people, loan rounds, loans, lent, repaid, owed, late, how many people are late, and instalments paid on time. Loans the group took in its own name count too. */
function group_figures(int $t, array $ids, string $today): array
{
    $ids = array_values(array_unique(array_map('intval', $ids))); if ($ids === []) { return []; } $in = implode(',', $ids); $out = array_fill_keys($ids, ['people' => 0, 'rounds' => 0, 'loans' => 0, 'lent' => '0', 'repaid' => '0', 'owed' => '0', 'late' => '0', 'late_people' => 0, 'days' => 0, 'due' => 0, 'timely' => 0]);
    foreach (q("SELECT customer_id, COUNT(*) AS n FROM customer_members WHERE tenant_id = ? AND customer_id IN ($in) AND left_on IS NULL GROUP BY customer_id", [$t]) as $r) { $out[(int) $r['customer_id']]['people'] = (int) $r['n']; }
    $from = "FROM loans l LEFT JOIN loan_applications a ON a.tenant_id = l.tenant_id AND a.id = l.loan_application_id LEFT JOIN group_loans g ON g.tenant_id = a.tenant_id AND g.id = a.group_loan_id WHERE l.tenant_id = ? AND COALESCE(g.customer_id, l.customer_id) IN ($in) AND l.disbursed_on IS NOT NULL";
    foreach (q("SELECT COALESCE(g.customer_id, l.customer_id) AS gid, COUNT(DISTINCT COALESCE(CONCAT('g', g.id), CONCAT('l', l.id))) AS rounds, COUNT(*) AS loans, SUM(l.principal_amount) AS lent, SUM((SELECT COALESCE(SUM(r.amount),0) FROM loan_repayments r WHERE r.tenant_id = l.tenant_id AND r.loan_id = l.id AND r.status = 'posted' AND r.reversal_of_id IS NULL)) AS repaid, SUM(IF(l.status IN ('active','in_arrears'), l.principal_outstanding + l.interest_outstanding + l.fees_outstanding + l.penalty_outstanding, 0)) AS owed, SUM(IF(l.status IN ('active','in_arrears'), l.arrears_amount, 0)) AS late, COUNT(DISTINCT IF(l.status IN ('active','in_arrears') AND l.days_overdue > 0, l.customer_id, NULL)) AS late_people, MAX(IF(l.status IN ('active','in_arrears'), l.days_overdue, 0)) AS days $from GROUP BY gid", [$t]) as $r) { $out[(int) $r['gid']] = array_diff_key($r, ['gid' => 1]) + $out[(int) $r['gid']]; }
    foreach (q("SELECT COALESCE(g.customer_id, l.customer_id) AS gid, COUNT(*) AS due, SUM(i.status = 'paid' AND i.paid_on <= i.due_date) AS timely FROM loan_schedule_items i JOIN loan_schedules s ON s.tenant_id = i.tenant_id AND s.id = i.loan_schedule_id AND s.is_current = 1 JOIN loans l ON l.tenant_id = s.tenant_id AND l.id = s.loan_id" . substr($from, strlen('FROM loans l')) . " AND i.instalment_no > 0 AND (i.status = 'paid' OR i.due_date < ?) GROUP BY gid", [$t, $today]) as $r) { $out[(int) $r['gid']]['due'] = (int) $r['due']; $out[(int) $r['gid']]['timely'] = (int) $r['timely']; }
    return $out;
}
/** The share of instalments paid on time, in words. */
function on_time(array $f): string { return (int) $f['due'] === 0 ? 'Nothing was due yet' : round($f['timely'] / $f['due'] * 100) . '% (' . number_format((int) $f['timely']) . ' of ' . number_format((int) $f['due']) . ')'; }
/** The groups a customer belongs to: [id => name]. */
function groups_of(int $t, int $customer): array { return array_column(q("SELECT c.id, c.display_name FROM customer_members m JOIN customers c ON c.tenant_id = m.tenant_id AND c.id = m.customer_id AND c.customer_type = 'group' WHERE m.tenant_id = ? AND m.member_customer_id = ? AND m.left_on IS NULL ORDER BY c.display_name", [$t, $customer])->fetchAll(), 'display_name', 'id'); }
/** Where a group loan stands: [words, badge state]. */
function group_loan_state(array $g): array
{
    if ($g['status'] !== 'approved') { return ['in_review' => ['Waiting for a decision', 'pending'], 'returned' => ['Sent back to be corrected', 'pending'], 'rejected' => ['Refused', 'rejected'], 'withdrawn' => ['Withdrawn', 'closed']][$g['status']]; } $n = (int) $g['n_wait']; $live = (int) $g['n_live'];
    return $n > 0 ? [$live > 0 || (int) $g['n_done'] > 0 ? $n . ' not paid out yet' : 'Approved, to be paid out', 'approved'] : ($live > 0 ? [(int) $g['days'] > 0 ? 'Late' : 'Being repaid', (int) $g['days'] > 0 ? 'overdue' : 'active'] : ['Finished', 'closed']);
}
/** The loan rounds of a group, newest first, with how far each one is. */
function group_rounds(int $t, int $group, int $id = 0): array
{
    return q("SELECT g.*, p.name AS product, u.full_name AS maker, v.full_name AS decider, (SELECT COUNT(*) FROM loan_applications a WHERE a.tenant_id = g.tenant_id AND a.group_loan_id = g.id) AS people, COALESCE(z.n_wait,0) AS n_wait, COALESCE(z.n_live,0) AS n_live, COALESCE(z.n_done,0) AS n_done, COALESCE(z.days,0) AS days, COALESCE(z.owed,0) AS owed, COALESCE(z.lent,0) AS lent, COALESCE(z.repaid,0) AS repaid
        FROM group_loans g JOIN loan_products p ON p.tenant_id = g.tenant_id AND p.id = g.loan_product_id LEFT JOIN users u ON u.tenant_id = g.tenant_id AND u.id = g.created_by LEFT JOIN users v ON v.tenant_id = g.tenant_id AND v.id = g.decided_by
        LEFT JOIN (SELECT a.group_loan_id, SUM(l.status = 'pending_disbursement') AS n_wait, SUM(l.status IN ('active','in_arrears')) AS n_live, SUM(l.status IN ('closed','written_off')) AS n_done, MAX(IF(l.status IN ('active','in_arrears'), l.days_overdue, 0)) AS days, SUM(IF(l.status IN ('active','in_arrears'), l.principal_outstanding + l.interest_outstanding + l.fees_outstanding + l.penalty_outstanding, 0)) AS owed, SUM(IF(l.disbursed_on IS NOT NULL, l.principal_amount, 0)) AS lent,
            SUM((SELECT COALESCE(SUM(r.amount),0) FROM loan_repayments r WHERE r.tenant_id = l.tenant_id AND r.loan_id = l.id AND r.status = 'posted' AND r.reversal_of_id IS NULL)) AS repaid FROM loan_applications a JOIN loans l ON l.tenant_id = a.tenant_id AND l.loan_application_id = a.id WHERE a.tenant_id = ? AND a.group_loan_id IS NOT NULL GROUP BY a.group_loan_id) z ON z.group_loan_id = g.id
        WHERE g.tenant_id = ? AND g.customer_id = ?" . ($id > 0 ? ' AND g.id = ?' : '') . ' ORDER BY g.id DESC', [$t, $t, $group, ...($id > 0 ? [$id] : [])])->fetchAll();
}
/** Where a group loan stands, as a coloured label. */
function group_loan_tag(array $g): string { [$words, $state] = group_loan_state($g); return '<span class="k-status ' . (['approved' => 'is-warn', 'pending' => 'is-warn', 'overdue' => 'is-bad', 'rejected' => 'is-bad', 'active' => 'is-good'][$state] ?? '') . '">' . e($words) . '</span>'; }
/** Why a member cannot leave the group now, or null. */
function member_stop(int $t, int $group, int $member, string $today, string $currency): ?string
{
    $l = one("SELECT g.reference, g.id FROM loan_applications a JOIN group_loans g ON g.tenant_id = a.tenant_id AND g.id = a.group_loan_id AND g.customer_id = ? LEFT JOIN loans l ON l.tenant_id = a.tenant_id AND l.loan_application_id = a.id WHERE a.tenant_id = ? AND a.customer_id = ? AND (a.status IN ('submitted','in_review') OR l.status = 'pending_disbursement') LIMIT 1", [$group, $t, $member]); if ($l !== null) { return 'This member is part of group loan ' . $l['reference'] . ', which is still being processed.'; }
    $mine = array_filter(still_owing($t, [$member], $today)[$member] ?? [], static fn($x) => $x['group_loan_id'] !== null && one('SELECT id FROM group_loans WHERE tenant_id = ? AND id = ? AND customer_id = ?', [$t, $x['group_loan_id'], $group]) !== null);
    return $mine === [] ? null : 'This member still owes ' . money(owing_total($mine), $currency) . ' on the loan taken with this group. It must be paid first.';
}
const GROUP_ROLES = ['' => 'Member', 'Leader' => 'Leader', 'Secretary' => 'Secretary', 'Treasurer' => 'Treasurer'];
// KUDIX:BLOCK GROUPS END

/**
 * Every loan that was paid out to a customer, the running ones first, with how it was repaid. Only facts are counted; there is no score.
 *
 * An instalment counts once it is paid or its date has passed. It is on time when it was paid on or before its due date.
 * After a new repayment plan, the instalments of the old plan still count: those paid, and those that were already late when the plan changed.
 */
function credit_history(int $t, int $customer, string $today, string $where, array $values): array
{
    $loans = []; foreach (q("SELECT l.*, p.name AS product, (SELECT COALESCE(SUM(r.amount), 0) FROM loan_repayments r WHERE r.tenant_id = l.tenant_id AND r.loan_id = l.id AND r.status = 'posted' AND r.reversal_of_id IS NULL) AS repaid, (SELECT COALESCE(SUM(r.amount), 0) FROM loan_repayments r WHERE r.tenant_id = l.tenant_id AND r.loan_id = l.id AND r.status = 'posted' AND r.reversal_of_id IS NULL AND r.method = 'gf') AS from_gf, (SELECT COALESCE(SUM(r.amount), 0) FROM loan_repayments r WHERE r.tenant_id = l.tenant_id AND r.loan_id = l.id AND r.status = 'posted' AND r.reversal_of_id IS NULL AND r.repayment_type = 'recovery') AS recovered,
        (SELECT COALESCE(SUM(w.amount), 0) FROM loan_write_offs w WHERE w.tenant_id = l.tenant_id AND w.loan_id = l.id AND w.status = 'posted' AND w.reversal_of_id IS NULL) AS written_off, (SELECT COALESCE(SUM(g.amount), 0) FROM loan_charges g WHERE g.tenant_id = l.tenant_id AND g.loan_id = l.id AND g.charge_type = 'penalty' AND g.status = 'posted' AND g.reversal_of_id IS NULL) AS penalties, (SELECT MAX(x.effective_date) FROM loan_restructures x WHERE x.tenant_id = l.tenant_id AND x.loan_id = l.id AND x.status = 'applied') AS replanned
        FROM loans l JOIN loan_products p ON p.tenant_id = l.tenant_id AND p.id = l.loan_product_id WHERE l.tenant_id = ? AND l.customer_id = ? AND l.status NOT IN ('pending_disbursement','cancelled') AND $where ORDER BY l.status IN ('active','in_arrears') DESC, l.disbursed_on DESC, l.id DESC", [$t, $customer, ...$values]) as $l) { $loans[(int) $l['id']] = $l + ['items' => [], 'good' => 0, 'late' => 0, 'open' => 0, 'worst' => 0, 'owes' => '0', 'behind' => '0', 'days' => 0]; }
    if ($loans === []) { return []; } $in = implode(',', array_fill(0, count($loans), '?'));
    foreach (q("SELECT s.loan_id, s.reason, s.is_current, s.version_no, (SELECT x.effective_date FROM loan_restructures x WHERE x.tenant_id = s.tenant_id AND x.old_schedule_id = s.id AND x.status = 'applied' LIMIT 1) AS replaced_on, i.instalment_no, i.due_date, i.paid_on, i.status, i.principal_due + i.interest_due + i.fees_due + i.penalty_due AS due, i.principal_paid + i.interest_paid + i.fees_paid + i.penalty_paid AS paid
        FROM loan_schedules s JOIN loan_schedule_items i ON i.tenant_id = s.tenant_id AND i.loan_schedule_id = s.id WHERE s.tenant_id = ? AND s.loan_id IN ($in) ORDER BY s.loan_id, s.version_no, i.instalment_no", [$t, ...array_keys($loans)]) as $i) {
        $l = &$loans[(int) $i['loan_id']]; $now = (int) $i['is_current'] === 1; $live = in_array($l['status'], ['active', 'in_arrears'], true); $left = bcsub($i['due'], $i['paid'], 4);
        if (bccomp($i['due'], '0', 4) <= 0 || $i['status'] === 'waived' || (!$now && $i['reason'] === 'prepayment')) { continue; } // An early payoff that was taken back leaves an unused plan.
        if ($now && $live) { $l['owes'] = bcadd($l['owes'], $left, 4); if ($i['due_date'] < $today) { $l['behind'] = bcadd($l['behind'], $left, 4); } }
        if ((int) $i['instalment_no'] === 0 && $i['reason'] !== 'prepayment') { continue; } // What was carried over from the old plan is counted there.
        $end = $now ? ($live ? $today : ($l['closed_on'] ?? $today)) : ($i['replaced_on'] ?? $l['closed_on'] ?? $today); $paid = $i['status'] === 'paid' && $i['paid_on'] !== null; if (!$paid && $i['due_date'] >= $end) { continue; }
        $n = max(0, (int) (new DateTimeImmutable($i['due_date']))->diff(new DateTimeImmutable($paid ? $i['paid_on'] : $end))->format('%r%a')); $kind = $paid ? ($n > 0 ? 'late' : 'good') : ($now && $l['status'] !== 'closed' ? 'open' : 'late'); $l[$kind]++; $l['worst'] = max($l['worst'], $n); if ($kind === 'open') { $l['days'] = max($l['days'], $n); }
        $l['items'][] = ['no' => (int) $i['instalment_no'], 'due' => $i['due_date'], 'paid_on' => $paid ? $i['paid_on'] : null, 'amount' => $i['due'], 'paid' => $i['paid'], 'late' => $n, 'kind' => $kind, 'moved' => !$paid && !$now, 'old' => !$now];
    }
    unset($l); foreach ($loans as &$l) { if ($l['status'] === 'written_off') { $l['owes'] = bcsub($l['written_off'], $l['recovered'], 4); $l['behind'] = $l['owes']; } } unset($l); return array_values($loans);
}
/** How a loan was repaid, in words: [colour, text]. */
function credit_words(array $l): array
{
    $times = $l['late'] === 1 ? 'late once' : 'late ' . $l['late'] . ' times';
    if ($l['status'] === 'written_off') { return bccomp($l['owes'], '0', 4) > 0 ? ['bad', 'Not repaid, written off'] : ['bad', 'Written off, repaid afterwards']; }
    if (!in_array($l['status'], ['active', 'in_arrears'], true)) { return $l['status'] === 'restructured' ? ['warn', 'Replaced by a new loan'] : ($l['late'] === 0 ? ['good', 'Fully paid, always on time'] : ['warn', 'Fully paid, ' . $times]); }
    if ($l['open'] > 0) { return ['bad', 'Behind by ' . $l['days'] . ($l['days'] === 1 ? ' day' : ' days')]; }
    return $l['good'] + $l['late'] === 0 ? ['', 'Nothing was due yet'] : ($l['late'] === 0 ? ['good', 'Always on time'] : ['warn', 'Up to date now, ' . $times]);
}
/** The share of instalments paid on time, or nothing when none was due yet. */
function credit_share(array $loans): ?int { $n = array_sum(array_column($loans, 'good')); $all = $n + array_sum(array_column($loans, 'late')) + array_sum(array_column($loans, 'open')); return $all === 0 ? null : intdiv($n * 100, $all); }

$me = require_login(); $scope = require_permission('customers.view'); $t = (int) $me['tenant_id']; $id = (int) input('id', 20, $_GET);
$c = find_customer($t, $id, $scope); if ($c === null) { kudix_stop(404, 'Customer not found', 'The customer does not exist, or belongs to a branch you cannot see.'); }
$group = in_array($c['customer_type'], ['joint', 'group'], true); $view = input('view', 20, $_GET); $contactTypes = ['next_of_kin' => 'Next of kin', 'emergency' => 'Emergency contact', 'reference' => 'Referee'];
/** Each action reaches only as far as its own permission. */
$may = static fn(string $perm): bool => can($perm) && find_customer($t, $id, $me['permissions'][$perm]) !== null;
$sensitive = $may('customers.approve'); $day = one('SELECT * FROM tenant_settings WHERE tenant_id = ?', [$t]);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check(); $do = input('do', 30); $stored = null; $unused = null; $done = false;
    $needs = ['edit' => 'customers.edit', 'address' => 'customers.edit', 'address_remove' => 'customers.edit', 'contact' => 'customers.edit', 'contact_remove' => 'customers.edit', 'member' => 'customers.edit', 'member_leave' => 'customers.edit', 'officer' => 'customers.edit', 'guarantor' => 'customers.edit', 'guarantor_photo' => 'customers.edit', 'guarantor_end' => 'customers.edit', 'consent' => 'customers.edit',
        'photo' => 'kyc.upload', 'document' => 'kyc.upload', 'document_archive' => 'kyc.upload', 'submit' => 'kyc.upload', 'document_decide' => 'kyc.review', 'decide' => 'kyc.review', 'note' => 'customer_notes.create', 'status' => 'customers.approve'][$do] ?? null;
    if ($needs === null) { kudix_stop(400, 'Nothing was changed', 'Open the customer again and choose an action.'); }
    $reach = require_permission($needs); require_writable_tenant(); $back = ['photo' => input('back', 5) === 'top' ? '' : 'kyc', 'document' => 'kyc', 'document_archive' => 'kyc', 'submit' => 'kyc', 'document_decide' => 'kyc', 'decide' => 'kyc', 'consent' => 'kyc', 'note' => 'notes'][$do] ?? ''; $said = 'Saved.';
    try {
        $done = attempt(function () use ($do, $reach, $t, $id, $me, $group, $contactTypes, $sensitive, $day, &$stored, &$unused, &$said): void {
            if (in_array($do, ['document', 'edit'], true)) { lock_tenant($t); }
            $c = find_customer($t, $id, $reach, true); need($c !== null, 'You cannot change this customer.'); need($c['status'] !== 'closed' || in_array($do, ['note', 'status'], true), 'This customer is closed.');
            $log = static fn(string $what, array $o = []) => audit("customer.$what", 'success', ['branch_id' => $c['branch_id'], 'target_type' => 'customer', 'target_id' => $id] + $o);
            // Changed identity details must be reviewed again.
            $recheck = static function () use ($t, $c, $id, &$said): void { if (in_array($c['kyc_status'], ['approved', 'submitted'], true)) { q("UPDATE customers SET kyc_status = 'incomplete' WHERE tenant_id = ? AND id = ?", [$t, $id]); $said = 'Saved. Approve the KYC again, because identity details changed.'; } };
            if ($do === 'edit') {
                [$main, $about] = customer_values($c['customer_type']); only_one_customer($t, $c['customer_type'], $main, $about, $id); $table = $c['customer_type'] === 'individual' ? 'customer_individuals' : 'customer_corporates'; $old = array_intersect_key($c, $main); $new = $main; $was = [];
                if ($about !== null) { $was = array_intersect_key(one("SELECT * FROM $table WHERE tenant_id = ? AND customer_id = ?", [$t, $id]), $about); q("UPDATE $table SET " . implode(', ', array_map(static fn($k) => "$k = ?", array_keys($about))) . ' WHERE tenant_id = ? AND customer_id = ?', [...array_values($about), $t, $id]); }
                q('UPDATE customers SET ' . implode(', ', array_map(static fn($k) => "$k = ?", array_keys($main))) . ' WHERE tenant_id = ? AND id = ?', [...array_values($main), $t, $id]);
                $old += $was; $new += $about ?? []; $changed = array_filter($new, static fn($v, $k) => $k === 'monthly_income' ? bccomp((string) ($v ?? '0'), (string) ($old[$k] ?? '0'), 4) !== 0 : (string) $v !== (string) $old[$k], ARRAY_FILTER_USE_BOTH);
                need($changed !== [], 'Nothing was changed.');
                $log('updated', ['before' => array_intersect_key($old, $changed), 'after' => $changed]);
                // Only changes that matter for safety are told. A new phone number is told to the old one too, so nobody can move it unnoticed.
                $told = array_values(array_unique(array_intersect_key(['phone' => 'phone number', 'alt_phone' => 'second phone number', 'email' => 'email address', 'first_name' => 'name', 'middle_name' => 'name', 'last_name' => 'name', 'registered_name' => 'name', 'display_name' => 'name', 'date_of_birth' => 'date of birth', 'id_type' => 'ID', 'id_number' => 'ID', 'contact_phone' => 'contact phone number'], $changed)));
                if ($told !== []) { $key = $id . ':' . bin2hex(random_bytes(6)); tell_customer($t, 'customer.updated', $id, ['what' => implode(' and ', $told)], $key); if (array_key_exists('phone', $changed) && (string) $old['phone'] !== '') { tell_customer($t, 'customer.updated', $id, ['what' => 'phone number'], "$key:old", $old['phone']); } }
                if (array_intersect(array_keys($changed), ['first_name', 'middle_name', 'last_name', 'date_of_birth', 'id_type', 'id_number', 'id_expires_on', 'registered_name', 'registration_number']) !== []) { $recheck(); }
            } elseif ($do === 'address') {
                $a = address_values(); need($a !== null, 'Enter the address.'); $kind = input('address_type', 20); need(in_array($kind, ['residential', 'business', 'postal'], true), 'Choose the address type.'); $first = one('SELECT id FROM customer_addresses WHERE tenant_id = ? AND customer_id = ? LIMIT 1', [$t, $id]) === null; $primary = $first || input('is_primary', 1) === '1';
                if ($primary) { q('UPDATE customer_addresses SET is_primary = 0 WHERE tenant_id = ? AND customer_id = ?', [$t, $id]); }
                q('INSERT INTO customer_addresses (tenant_id, customer_id, address_type, line1, landmark, city, district, region, ghanapost_gps, is_primary) VALUES (?,?,?,?,?,?,?,?,?,?)', [$t, $id, $kind, ...array_values($a), $primary ? 1 : 0]); $log('address_added', ['after' => $a]);
            } elseif ($do === 'address_remove' || $do === 'contact_remove') {
                $table = $do === 'address_remove' ? 'customer_addresses' : 'customer_contacts'; $row = one("SELECT * FROM $table WHERE tenant_id = ? AND customer_id = ? AND id = ?", [$t, $id, (int) input('row', 20)]); need($row !== null, 'That entry was not found.');
                q("DELETE FROM $table WHERE tenant_id = ? AND id = ?", [$t, $row['id']]); $log($do === 'address_remove' ? 'address_removed' : 'contact_removed', ['before' => array_diff_key($row, ['tenant_id' => 1, 'customer_id' => 1])]);
            } elseif ($do === 'contact') {
                $kind = input('contact_type', 20); $name = input('full_name', 150); $phone = parse_phone(input('contact_phone', 25)); need(isset($contactTypes[$kind]) && $name !== '', 'Enter the contact\'s name.'); need($phone !== null, 'Enter a valid phone number for the contact.');
                q('INSERT INTO customer_contacts (tenant_id, customer_id, contact_type, full_name, relationship, phone, address) VALUES (?,?,?,?,?,?,?)', [$t, $id, $kind, $name, input('relationship', 60) ?: null, $phone, input('contact_address', 255) ?: null]); $log('contact_added', ['after' => ['type' => $kind, 'name' => $name, 'phone' => $phone]]);
            } elseif ($do === 'member') {
                need($group, 'Only joint and group customers have members.'); $m = one("SELECT * FROM customers WHERE tenant_id = ? AND customer_number = ?", [$t, strtoupper(input('member_number', 40))]);
                need($m !== null && $m['customer_type'] === 'individual', 'Enter the customer number of an individual customer, for example C0000001.'); need($m['status'] !== 'closed', 'That customer is closed.'); need($day['allow_interbranch'] || (int) $m['branch_id'] === (int) $c['branch_id'], 'That customer belongs to another branch.');
                q('INSERT INTO customer_members (tenant_id, customer_id, member_customer_id, member_role, is_signatory, joined_on) VALUES (?,?,?,?,?,?) ON DUPLICATE KEY UPDATE member_role = VALUES(member_role), is_signatory = VALUES(is_signatory), joined_on = IF(left_on IS NULL, joined_on, VALUES(joined_on)), left_on = NULL', [$t, $id, $m['id'], input('member_role', 60) ?: null, input('is_signatory', 1) === '1' ? 1 : 0, $day['business_date']]);
                $log('member_added', ['after' => ['member' => $m['customer_number'], 'name' => $m['display_name']]]); $recheck();
            } elseif ($do === 'member_leave') {
                $m = one('SELECT m.*, c.customer_number FROM customer_members m JOIN customers c ON c.tenant_id = m.tenant_id AND c.id = m.member_customer_id WHERE m.tenant_id = ? AND m.customer_id = ? AND m.id = ? AND m.left_on IS NULL', [$t, $id, (int) input('row', 20)]); need($m !== null, 'That member was not found.'); $why = member_stop($t, $id, (int) $m['member_customer_id'], $day['business_date'], $day['currency']); need($why === null, (string) $why);
                need(one("SELECT s.id FROM savings_account_signatories s JOIN savings_accounts a ON a.tenant_id = s.tenant_id AND a.id = s.savings_account_id WHERE s.tenant_id = ? AND a.customer_id = ? AND s.customer_id = ? AND s.status = 'active' AND a.status <> 'closed' LIMIT 1", [$t, $id, $m['member_customer_id']]) === null, 'This member still signs on an account. Remove them as a signatory first.');
                q('UPDATE customer_members SET left_on = ? WHERE tenant_id = ? AND id = ?', [$day['business_date'], $t, $m['id']]); $log('member_left', ['before' => ['member' => $m['customer_number']]]);
            } elseif ($do === 'officer') {
                need($reach !== 'own', 'Only someone who works across the branch can change this.'); $staff = officers($t); [$area, $o, $home] = area_values($t, areas($t));
                // The branch stays: the accounts and loans of the customer belong to it. With the three roles everybody works in every branch, so any area can be chosen.
                need($home === null || gf_only() || $home === (int) $c['branch_id'], 'That area belongs to another branch. The accounts of this customer are kept in their own branch.');
                q('UPDATE customers SET assigned_officer_id = ?, area_id = ? WHERE tenant_id = ? AND id = ?', [$o, $area === null ? null : (int) $area['id'], $t, $id]); $log('officer_changed', ['before' => ['officer' => $c['assigned_officer_id'], 'area' => $c['area_id']], 'after' => ['officer' => $staff[$o ?? 0] ?? null, 'area' => $area['name'] ?? null]]);
                if (input('with_loans', 1) === '1' && $o !== null) { $n = q("UPDATE loans SET officer_user_id = ? WHERE tenant_id = ? AND customer_id = ? AND status IN ('active','in_arrears','pending_disbursement') AND NOT officer_user_id <=> ?", [$o, $t, $id, $o])->rowCount(); q("UPDATE loan_applications SET assigned_officer_id = ? WHERE tenant_id = ? AND customer_id = ? AND status IN ('draft','submitted','in_review','approved')", [$o, $t, $id]); if ($n > 0) { audit('loan.officer_changed', 'success', ['branch_id' => $c['branch_id'], 'target_type' => 'customer', 'target_id' => $id, 'after' => ['officer' => $o, 'loans' => $n]]); } }
            } elseif ($do === 'guarantor') {
                $v = guarantor_values(); need($v !== null, 'Enter the guarantor.'); $file = $_FILES['g_photo'] ?? []; need(is_array($file) && ($file['error'] ?? 4) !== UPLOAD_ERR_NO_FILE, 'Add a picture of the guarantor.'); $stored = store_upload($file, $t, 'guarantor_photo', ['image/png', 'image/jpeg'], 2097152)['storage_path']; add_guarantor($t, $id, $v, $stored); $log('guarantor_added', ['after' => ['name' => $v['full_name'], 'phone' => $v['phone']]]);
            } elseif ($do === 'guarantor_photo') {
                $g = one('SELECT * FROM customer_guarantors WHERE tenant_id = ? AND customer_id = ? AND id = ? AND is_active = 1', [$t, $id, (int) input('row', 20)]); need($g !== null, 'That guarantor was not found.'); $file = $_FILES['g_photo'] ?? []; $stored = store_upload(is_array($file) ? $file : [], $t, 'guarantor_photo', ['image/png', 'image/jpeg'], 2097152)['storage_path'];
                // An older picture may still belong to a loan, so it is kept. Applications without a picture receive this one.
                q('UPDATE customer_guarantors SET photo_path = ? WHERE tenant_id = ? AND id = ?', [$stored, $t, $g['id']]); q("UPDATE loan_guarantors g JOIN loan_applications a ON a.tenant_id = g.tenant_id AND a.id = g.loan_application_id AND a.status IN ('draft','submitted','in_review') SET g.photo_path = ? WHERE g.tenant_id = ? AND g.customer_guarantor_id = ? AND g.photo_path IS NULL", [$stored, $t, $g['id']]); $log('guarantor_picture_changed', ['after' => ['name' => $g['full_name']]]);
            } elseif ($do === 'guarantor_end') {
                $g = one('SELECT * FROM customer_guarantors WHERE tenant_id = ? AND customer_id = ? AND id = ? AND is_active = 1', [$t, $id, (int) input('row', 20)]); need($g !== null, 'That guarantor was not found.'); need(one("SELECT g.id FROM loan_guarantors g JOIN loans l ON l.tenant_id = g.tenant_id AND l.loan_application_id = g.loan_application_id AND l.status IN ('active','in_arrears','pending_disbursement','written_off') WHERE g.tenant_id = ? AND g.customer_guarantor_id = ? AND g.status = 'verified' LIMIT 1", [$t, $g['id']]) === null, 'This guarantor stands for a loan that is not repaid yet.');
                q('UPDATE customer_guarantors SET is_active = 0 WHERE tenant_id = ? AND id = ?', [$t, $g['id']]); $log('guarantor_removed', ['before' => ['name' => $g['full_name']]]);
            } elseif ($do === 'consent') {
                $kind = input('consent_type', 40); $yes = input('granted', 1); $how = input('channel', 40); need(isset(CONSENT_TYPES[$kind]) && in_array($yes, ['0', '1'], true) && $how !== '', 'Choose the consent and say how it was given.');
                q('INSERT INTO customer_consents (tenant_id, customer_id, consent_type, granted, channel, recorded_by) VALUES (?,?,?,?,?,?)', [$t, $id, $kind, (int) $yes, $how, $me['id']]); $log('consent_recorded', ['after' => ['consent' => $kind, 'granted' => $yes === '1', 'channel' => $how]]);
            } elseif ($do === 'photo' || $do === 'document') {
                $file = $_FILES['file'] ?? []; $file = is_array($file) ? $file : []; 
                $max = (int) setting('upload_max_bytes', '5242880');
                if ($do === 'photo') { $stored = store_upload($file, $t, 'customer_photo', ['image/png', 'image/jpeg'], min($max, 2097152))['storage_path']; $unused = $c['photo_path']; q('UPDATE customers SET photo_path = ? WHERE tenant_id = ? AND id = ?', [$stored, $t, $id]); $log('photo_changed'); }
                else {
                    $kind = input('document_type', 60); need(isset(DOCUMENT_TYPES[$kind]), 'Choose the document type.'); $end = input('expires_on', 10); need($end === '' || (parse_date($end) !== null && $end >= $day['business_date']), 'The expiry date must be today or later.'); need_capacity($t, 'storage_mb');
                    $s = store_upload($file, $t, 'customer_document', ['image/png', 'image/jpeg', 'application/pdf'], $max); $stored = $s['storage_path'];
                    q('INSERT INTO customer_documents (tenant_id, customer_id, document_type, document_number, storage_path, original_name, mime_type, size_bytes, sha256, expires_on, uploaded_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)', [$t, $id, $kind, input('document_number', 80) ?: null, $s['storage_path'], $s['original_name'], $s['mime_type'], $s['size_bytes'], $s['sha256'], $end ?: null, $me['id']]);
                    $log('document_added', ['after' => ['type' => $kind, 'file' => $s['original_name'], 'sha256' => $s['sha256']]]);
                }
            } elseif ($do === 'document_archive' || $do === 'document_decide') {
                $d = one("SELECT * FROM customer_documents WHERE tenant_id = ? AND customer_id = ? AND id = ? AND status <> 'archived' FOR UPDATE", [$t, $id, (int) input('row', 20)]); need($d !== null, 'That document was not found.'); $new = $do === 'document_archive' ? 'archived' : input('decision', 10); $note = input('review_note', 255);
                if ($do === 'document_decide') { need($d['status'] === 'pending' && in_array($new, ['approved', 'rejected'], true), 'This document has already been reviewed.'); need($new === 'approved' || $note !== '', 'Say why the document is rejected.'); }
                q('UPDATE customer_documents SET status = ?' . ($do === 'document_decide' ? ', reviewed_by = ?, reviewed_at = UTC_TIMESTAMP(), review_note = ?' : '') . ' WHERE tenant_id = ? AND id = ?', [$new, ...($do === 'document_decide' ? [$me['id'], $note ?: null] : []), $t, $d['id']]); $log("document_$new", ['reason' => $note ?: null, 'after' => ['document' => $d['id'], 'type' => $d['document_type']]]);
            } elseif ($do === 'submit') {
                need(in_array($c['kyc_status'], ['incomplete', 'rejected', 'expired'], true), 'KYC is already ' . $c['kyc_status'] . '.'); $gaps = kyc_missing($t, $c); need($gaps === [], 'Still missing: ' . implode(', ', $gaps) . '.');
                q("UPDATE customers SET kyc_status = 'submitted' WHERE tenant_id = ? AND id = ?", [$t, $id]); q("INSERT INTO customer_kyc_reviews (tenant_id, customer_id, decision, comment, reviewed_by) VALUES (?,?, 'submitted', ?, ?)", [$t, $id, input('comment', 500) ?: null, $me['id']]); $log('kyc_submitted'); $said = 'Submitted for review.';
            } elseif ($do === 'decide') {
                // Whoever has the permission decides, also the person who added the documents.
                need($c['kyc_status'] !== 'approved', 'This KYC is already approved.'); $new = input('decision', 10); need($new === 'approved' || $c['kyc_status'] === 'submitted' || $new === 'rejected' && $c['kyc_status'] === 'incomplete', 'This KYC is not waiting for a decision.'); $risk = input('risk_rating', 10); $why = input('comment', 500); $by = (int) q("SELECT reviewed_by FROM customer_kyc_reviews WHERE tenant_id = ? AND customer_id = ? AND decision = 'submitted' ORDER BY id DESC LIMIT 1", [$t, $id])->fetchColumn();
                need(in_array($new, ['approved', 'rejected', 'returned'], true), 'Choose a decision.'); need(!is_own_customer($t, (int) $me['id'], $id), 'You cannot review your own customer record.'); need($new === 'approved' || $why !== '', 'Say what is wrong, so that it can be corrected.');
                if ($new === 'approved') { need(in_array($risk, ['low', 'medium', 'high'], true), 'Choose a risk rating.'); $gaps = kyc_missing($t, $c); need($gaps === [], 'Still missing: ' . implode(', ', $gaps) . '.'); q("UPDATE customer_documents SET status = 'approved', reviewed_by = ?, reviewed_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND customer_id = ? AND status = 'pending'", [$me['id'], $t, $id]); }
                q('INSERT INTO customer_kyc_reviews (tenant_id, customer_id, decision, risk_rating, comment, reviewed_by) VALUES (?,?,?,?,?,?)', [$t, $id, $new, $new === 'approved' ? $risk : null, $why ?: null, $me['id']]);
                q('UPDATE customers SET kyc_status = ?, status = ?, risk_rating = ? WHERE tenant_id = ? AND id = ?', [$new === 'returned' ? 'incomplete' : $new, $new === 'approved' && $c['status'] === 'pending' ? 'active' : $c['status'], $new === 'approved' ? $risk : $c['risk_rating'], $t, $id]);
                $log('kyc_' . $new, ['reason' => $why ?: null, 'after' => ['risk' => $new === 'approved' ? $risk : null, 'own_submission' => $by === (int) $me['id']]]); if ($new === 'approved' && $c['status'] === 'pending') { tell_customer($t, 'customer.approved', $id, ['number' => $c['customer_number']], (string) $id); } if ($new === 'rejected') { tell_customer($t, 'customer.kyc', $id, [], $id . ':' . bin2hex(random_bytes(6))); } $said = ['approved' => 'KYC approved.', 'rejected' => 'KYC rejected.', 'returned' => 'Returned for correction.'][$new];
            } elseif ($do === 'note') {
                $note = input('note', 5000); $hide = input('is_sensitive', 1) === '1'; need($note !== '', 'Write a note.'); q('INSERT INTO customer_notes (tenant_id, customer_id, note, is_sensitive, created_by) VALUES (?,?,?,?,?)', [$t, $id, $note, $hide ? 1 : 0, $me['id']]); $log('note_added', ['after' => ['sensitive' => $hide]]);
            } elseif ($do === 'status') {
                $new = input('status', 20); $why = input('reason', 500); $steps = ['pending' => ['active', 'closed'], 'active' => ['inactive', 'suspended', 'closed'], 'inactive' => ['active', 'suspended', 'closed'], 'suspended' => ['active', 'closed'], 'closed' => ['active']];
                need(in_array($new, $steps[$c['status']], true), 'Choose a new status.'); need($why !== '', 'Give a reason.'); need(!is_own_customer($t, (int) $me['id'], $id), 'You cannot change your own customer record.'); need($new !== 'active' || !$day['require_kyc_approval'] || $c['kyc_status'] === 'approved' || $c['kyc_status'] === 'expired' && $c['status'] !== 'pending', 'KYC must be approved before this customer can be active.');
                if ($new === 'closed') {
                    // An empty guaranteed fund account closes with the customer and opens again with them.
                    $gf = gf_account($t, $id, true); need($gf === null || $gf['status'] === 'closed' || (bccomp($gf['ledger_balance'], '0', 4) === 0 && bccomp($gf['hold_amount'], '0', 4) === 0), 'The guaranteed fund still holds money. Pay it out first.'); if ($gf !== null && $gf['status'] !== 'closed') { q("UPDATE savings_accounts SET status = 'closed', closed_on = ? WHERE tenant_id = ? AND id = ?", [$day['business_date'], $t, $gf['id']]); }
                    need(one("SELECT id FROM savings_accounts WHERE tenant_id = ? AND customer_id = ? AND status <> 'closed' LIMIT 1", [$t, $id]) === null, 'Close this customer\'s savings accounts first.'); need(one("SELECT id FROM susu_accounts WHERE tenant_id = ? AND customer_id = ? AND status <> 'closed' LIMIT 1", [$t, $id]) === null, 'Close this customer\'s susu accounts first.'); need(one("SELECT id FROM loans WHERE tenant_id = ? AND customer_id = ? AND status IN ('active','in_arrears','pending_disbursement') LIMIT 1", [$t, $id]) === null, 'This customer still has a loan.'); need(one("SELECT id FROM fixed_deposits WHERE tenant_id = ? AND customer_id = ? AND status IN ('pending','active','matured') LIMIT 1", [$t, $id]) === null, 'This customer still has a fixed deposit.'); }
                elseif ($c['status'] === 'closed') { $gf = gf_account($t, $id, true); if ($gf !== null && $gf['status'] === 'closed') { q("UPDATE savings_accounts SET status = 'active', closed_on = NULL WHERE tenant_id = ? AND id = ?", [$t, $gf['id']]); } }
                q('UPDATE customers SET status = ?, closed_at = ? WHERE tenant_id = ? AND id = ?', [$new, $new === 'closed' ? gmdate('Y-m-d H:i:s') : null, $t, $id]); $log('status_changed', ['reason' => $why, 'before' => ['status' => $c['status']], 'after' => ['status' => $new]]);
                // A suspension is never announced, because it may belong to an investigation.
                if ($new !== 'suspended' && $c['status'] !== 'pending') { tell_customer($t, 'customer.status', $id, ['status' => ['active' => 'active again', 'inactive' => 'inactive', 'closed' => 'closed'][$new]], $id . ':' . bin2hex(random_bytes(6))); }
            }
        });
    } catch (PDOException $x) { if (!is_duplicate($x)) { throw $x; } flash('danger', 'Another customer already has this ID or registration number.'); }
    finally { $drop = $done ? $unused : $stored; drop_upload($drop); }
    if ($done) { flash('success', $said); } redirect("customer.php?id=$id" . ($back !== '' ? "&view=$back" : ''));
}

$tabs = ['' => 'Profile', 'kyc' => 'KYC', 'accounts' => 'Accounts', 'credit' => 'Credit history', 'notes' => 'Notes', 'activity' => 'Activity']; if (!can('loans.view') || !in_array('loans', $me['modules'], true)) { unset($tabs['credit']); } if (!can('kyc.view')) { unset($tabs['kyc']); } if (!can('customer_notes.view')) { unset($tabs['notes']); } if (!isset($tabs[$view])) { $view = ''; }
$open = $c['status'] !== 'closed' && $me['tenant_status'] !== 'read_only'; $edit = $open && $may('customers.edit'); $upload = $open && $may('kyc.upload'); $review = $open && $may('kyc.review');
$about = $c['customer_type'] === 'individual' ? one('SELECT * FROM customer_individuals WHERE tenant_id = ? AND customer_id = ?', [$t, $id]) : ($c['customer_type'] === 'corporate' ? one('SELECT * FROM customer_corporates WHERE tenant_id = ? AND customer_id = ?', [$t, $id]) : []);
$branch = q('SELECT name FROM branches WHERE tenant_id = ? AND id = ?', [$t, $c['branch_id']])->fetchColumn(); $officer = $c['assigned_officer_id'] === null ? null : q('SELECT full_name FROM users WHERE tenant_id = ? AND id = ?', [$t, $c['assigned_officer_id']])->fetchColumn();
$gfa = gf_account($t, $id); $gfc = can('loans.view') ? gf_checks($t, [$id])[$id] ?? null : null; $area = $c['area_id'] === null ? null : one('SELECT name FROM areas WHERE tenant_id = ? AND id = ?', [$t, $c['area_id']])['name']; $row = static fn(string $l, mixed $v): string => $v === null || $v === '' ? '' : '<dt>' . e($l) . '</dt><dd>' . e($v) . '</dd>'; $small = static fn(string $do, int $r, string $button, string $ask) => post_form($do, '<input type="hidden" name="row" value="' . $r . '">', $button, $ask, 'btn-sm btn-outline-secondary');
// What the running loans still owe: everything, what is due by today, and since when.
$owe = can('loans.view') && in_array('loans', $me['modules'], true) ? one("SELECT COUNT(DISTINCT l.id) AS n, COALESCE(SUM(i.principal_due + i.interest_due + i.fees_due + i.penalty_due - i.principal_paid - i.interest_paid - i.fees_paid - i.penalty_paid), 0) AS total, COALESCE(SUM(IF(i.due_date <= ?, i.principal_due + i.interest_due + i.fees_due + i.penalty_due - i.principal_paid - i.interest_paid - i.fees_paid - i.penalty_paid, 0)), 0) AS due FROM loans l JOIN loan_schedules s ON s.tenant_id = l.tenant_id AND s.loan_id = l.id AND s.is_current = 1 JOIN loan_schedule_items i ON i.tenant_id = s.tenant_id AND i.loan_schedule_id = s.id AND i.status <> 'waived' WHERE l.tenant_id = ? AND l.customer_id = ? AND l.status IN ('active','in_arrears')", [$day['business_date'], $t, $id]) : null; if ($owe !== null && (int) $owe['n'] === 0) { $owe = null; }
page_start($c['display_name'], $c['customer_number'] . ', ' . $branch, [$c['id'], $c['display_name']]);
?>
<nav class="k-tabs" aria-label="Customer sections"><?php foreach ($tabs as $k => $l): ?><a href="customer.php?id=<?= $id ?><?= $k === '' ? '' : "&amp;view=$k" ?>"<?= $k === $view ? ' aria-current="page"' : '' ?>><?= e($l) ?></a><?php endforeach; ?></nav>
<?php $on = static fn(string $m): bool => in_array($m, $me['modules'], true); $links = $open ? array_filter([
    $edit ? ['customer.php?id=' . $id . '&edit=1#edit', 'Edit customer', 'pen'] : null, can('loan_applications.create') && $on('loans') ? [($c['customer_type'] === 'group' && gf_only() ? 'group_apply.php?group=' : 'loan_apply.php?customer=') . $id, 'New loan application', 'file-signature'] : null, ($gfa !== null && can('savings_transactions.deposit') && $on('savings')) || (can('loans.repay') && $on('loans')) ? ['take_deposit.php?customer=' . $id, 'Deposit', 'hand-holding-dollar'] : null, can('customers.view') && can('loans.view') ? ['balance.php?customer=' . $id, 'Reconcile', 'scale-balanced'] : null, can('savings_accounts.create') && $on('savings') ? ['savings_open.php?customer=' . $id, 'Open savings account', 'piggy-bank'] : null,
    can('susu_accounts.create') && $on('susu') ? ['susu_open.php?customer=' . $id, 'Open susu account', 'book-open'] : null, can('fixed_deposits.create') && $on('fixed_deposits') ? ['deposit_open.php?customer=' . $id, 'Open fixed deposit', 'vault'] : null]) : []; ?>
<?php if ($links !== []): ?><div class="k-actions k-quick mb-3 k-noprint"><?php foreach ($links as [$to, $what, $icon]): ?><a class="btn btn-outline-primary" href="<?= e($to) ?>"><i class="fa-solid fa-<?= $icon ?>" aria-hidden="true"></i> <?= e($what) ?></a><?php endforeach; ?></div><?php endif; ?><?= $open ? ask_note('customers.edit', 'change customer details') : '' ?>
<?php if ($view !== 'accounts' && can('loans.view') && $on('loans')): [$w, $p] = $me['permissions']['loans.view'] === 'own' ? ['l.officer_user_id = ?', [$me['id']]] : branch_filter($me['permissions']['loans.view'], 'l.branch_id'); foreach (q("SELECT l.* FROM loans l WHERE l.tenant_id = ? AND l.customer_id = ? AND l.status = 'pending_disbursement' AND $w ORDER BY l.id", [$t, $id, ...$p])->fetchAll() as $l): ?><div class="alert alert-warning k-noprint" role="status"><i class="fa-solid fa-hand-holding-dollar" aria-hidden="true"></i><span>Loan <a href="loan.php?id=<?= $l['id'] ?>"><?= e($l['loan_number']) ?></a> of <?= e(money($l['principal_amount'], $l['currency'])) ?> is approved and ready to pay out. <?= payout_way($t, $l) ?></span></div><?php endforeach; endif; ?>
<?php if ($view === ''): ?>
<section class="k-panel"><div class="k-panel-head"><h2>Details</h2><div class="k-actions"><?php if (can('kyc.view') && $c['kyc_status'] !== 'approved' && $open): ?><a class="btn btn-sm btn-primary" href="customer.php?id=<?= $id ?>&amp;view=kyc">Finish KYC</a><?php endif; ?><?= badge($c['status']) ?></div></div><?php if ($owe !== null || $gfc !== null): ?><dl class="k-worth" data-live="worth"><?php if ($owe !== null): ?><div><dt>Loan to be paid</dt><dd class="k-bad"><?= e(money($owe['total'], $day['currency'])) ?></dd><dd><?= bccomp($owe['due'], '0', 4) > 0 ? e(money($owe['due'], $day['currency'])) . ' is due now' : 'Nothing is due now' ?></dd></div><?php endif; ?><?php if ($gfc !== null): ?><div><dt>Guaranteed fund balance</dt><dd class="<?= gf_colour($gfc) ?>"><?= e(money($gfc['balance'], $day['currency'])) ?></dd><dd><?= e($gfc['says']) ?></dd></div><?php endif; ?></dl><?php endif; ?>
<div class="k-person"><?= customer_photo($c) ?><dl class="k-facts"><?php
    echo $row('Phone', $c['phone']) . $row('Second phone', $c['alt_phone']) . $row('Email', $c['email']);
    if ($c['customer_type'] === 'individual') { echo $row('Title', $about['title']) . $row('Date of birth', $about['date_of_birth'] === null ? null : show_date($about['date_of_birth'])) . $row('Gender', ucfirst((string) $about['gender'])) . $row('Marital status', ucfirst((string) $about['marital_status'])) . $row('Nationality', $about['nationality']) . $row('ID', $about['id_number'] === null ? null : (ID_TYPES[$about['id_type']] ?? 'ID') . ' ' . $about['id_number'] . ($about['id_expires_on'] !== null ? ', expires ' . show_date($about['id_expires_on']) : '')) . $row('Occupation', implode(', ', array_filter([$about['occupation'], $about['employer']]))) . $row('Monthly income', $about['monthly_income'] === null ? null : money($about['monthly_income'], $day['currency'])); }
    if ($c['customer_type'] === 'corporate') { echo $row('Registration number', $about['registration_number']) . $row('Tax number', $about['tax_number']) . $row('Type', implode(', ', array_filter([$about['business_type'], $about['industry']]))) . $row('Registered on', $about['registered_on'] === null ? null : show_date($about['registered_on'])) . $row('Contact person', implode(', ', array_filter([$about['contact_person'], $about['contact_phone']]))); }
    echo $row('Classification', $c['classification']) . $row('Customer since', show_date($c['joined_on'])) . $row('Area', $area) . $row('Officer', $officer) . $row('Loan repayment account', $c['loan_account_number']) . $row('Guaranteed fund account', $gfa['account_number'] ?? null) . (can('loans.view') && fee_first($t) && bccomp($fee = fee_left($t, $id), '0', 4) > 0 ? $row('Processing and application fee', money($fee, $day['currency']) . ' paid, for the next application') : '') . '<dt>KYC</dt><dd>' . badge($c['kyc_status']) . '</dd>';
?></dl></div>
<?php if ($edit): ?><details class="mt-4" id="edit"<?= isset($_GET['edit']) ? ' open' : '' ?>><summary>Edit details</summary><?= post_form('edit', customer_inputs($c['customer_type'], ($about ?? []) + $c), 'Save details') ?></details><?php endif; ?></section>
<?php if ($c['customer_type'] === 'group'): $people = group_members($t, $id); $owing = $owe !== null || (can('loans.view') && $on('loans')) ? still_owing($t, array_keys($people), $day['business_date']) : []; ?><section class="k-panel"><div class="k-panel-head"><h2>Members</h2><a class="btn btn-sm btn-primary" href="group.php?id=<?= $id ?>">Open the group</a></div><?php if ($people === []): ?><p class="k-empty">No members yet. Open the group to add them.</p><?php else: ?><p class="mb-0"><?php foreach ($people as $k => $m): ?><span class="k-chip"><?= e($m['display_name']) ?><?= isset($owing[$k]) ? ' <strong class="k-bad">' . e(money(owing_total($owing[$k]), $day['currency'])) . '</strong>' : '' ?></span><?php endforeach; ?></p><?php endif; ?></section>
<?php elseif ($group): $members = q('SELECT m.*, c.display_name, c.customer_number, c.phone, c.kyc_status FROM customer_members m JOIN customers c ON c.tenant_id = m.tenant_id AND c.id = m.member_customer_id WHERE m.tenant_id = ? AND m.customer_id = ? ORDER BY m.left_on IS NOT NULL, c.display_name', [$t, $id])->fetchAll(); ?>
<section class="k-panel"><h2>Members</h2><?php if ($members === []): ?><p class="k-empty">No members yet. At least two are needed.</p><?php else: ?><div class="table-responsive"><table class="table"><thead><tr><th>Name</th><th>Number</th><th>Phone</th><th>Role</th><th>KYC</th><th>Member</th><th></th></tr></thead><tbody><?php foreach ($members as $m): ?><tr><td><?= who($m['member_customer_id'], $m['display_name'], '', 'customer.php?id=' . $m['member_customer_id']) ?></td><td><?= e($m['customer_number']) ?></td><td><?= e($m['phone'] ?? '-') ?></td><td><?= e($m['member_role'] ?? '-') ?><?= $m['is_signatory'] ? ', signatory' : '' ?></td><td><?= badge($m['kyc_status']) ?></td><td><?= $m['left_on'] === null ? 'Since ' . e(show_date($m['joined_on'])) : 'Left ' . e(show_date($m['left_on'])) ?></td><td><?= $edit && $m['left_on'] === null ? $small('member_leave', (int) $m['id'], 'Remove', 'Remove ' . $m['display_name'] . ' from this customer?') : '' ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?>
<?php if ($edit): ?><details class="mt-3"><summary>Add a member</summary><?= post_form('member', '<div class="k-grid">' . field('member_number', 'Customer number', '', 'text', ['required' => true, 'maxlength' => 40], 'Of an individual customer') . field('member_role', 'Role (optional)', '', 'text', ['maxlength' => 60], 'Such as Chairperson') . '</div>' . check_box('is_signatory', 'May sign for this customer', true), 'Add member') ?></details><?php endif; ?></section>
<?php endif; ?>
<?php $list = q('SELECT * FROM customer_guarantors WHERE tenant_id = ? AND customer_id = ? AND is_active = 1 ORDER BY id', [$t, $id])->fetchAll(); if ($list !== [] || $c['customer_type'] !== 'group' || !gf_only()): ?><section class="k-panel" id="guarantors"><h2>Guarantors</h2><?php if ($list === []): ?><p class="k-empty">No guarantor yet. A loan application needs one.</p><?php else: ?><div class="table-responsive"><table class="table"><thead><tr><th>Guarantor</th><th>ID</th><th>Work and address</th><th></th></tr></thead><tbody><?php foreach ($list as $g): ?><tr><td><span class="k-who"><?= guarantor_face($g) ?><span class="k-who-text"><span><?= e($g['full_name']) ?></span><small><?= e(implode(', ', array_filter([$g['relationship'], $g['phone'], $g['alt_phone']]))) ?></small></span></span></td><td><?= e((ID_TYPES[$g['id_type']] ?? 'ID') . ' ' . $g['id_number']) ?></td><td><?= e(implode(', ', array_filter([$g['occupation'], $g['workplace']]))) ?><br><small><?= e($g['address'] ?? '') ?></small></td><td><?php if ($edit): ?><div class="k-actions"><details><summary><?= $g['photo_path'] === null ? 'Add the picture' : 'New picture' ?></summary><?= post_form('guarantor_photo', '<input type="hidden" name="row" value="' . $g['id'] . '">' . field('g_photo', 'Picture', '', 'file', ['required' => true, 'accept' => 'image/png,image/jpeg', 'suffix' => $g['id'], 'data-shrink' => 800], 'JPG or PNG, up to 2 MB'), 'Save picture', '', 'btn-sm btn-primary', true) ?></details><?= $small('guarantor_end', (int) $g['id'], 'Remove', 'Remove ' . $g['full_name'] . ' as a guarantor of this customer?') ?></div><?php endif; ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?>
<?php if ($edit): ?><details class="mt-3"><summary>Add a guarantor</summary><?= post_form('guarantor', guarantor_inputs(), 'Add guarantor', '', 'btn-primary', true) ?></details><?php endif; ?></section><?php endif; ?>
<section class="k-panel" id="contacts"><details<?= isset($_GET['more']) ? ' open' : '' ?>><summary>Address and next of kin</summary><div class="row g-4 mt-1"><div class="col-lg-6"><h2>Addresses</h2><?php $list = q('SELECT * FROM customer_addresses WHERE tenant_id = ? AND customer_id = ? ORDER BY is_primary DESC, id', [$t, $id])->fetchAll(); if ($list === []): ?><p class="k-empty">No address yet.</p><?php endif; foreach ($list as $a): ?><div class="d-flex justify-content-between gap-3 mb-3"><div><strong><?= e(ucfirst($a['address_type'])) ?><?= $a['is_primary'] ? ', main' : '' ?></strong><br><?= e(implode(', ', array_filter([$a['line1'], $a['landmark'], $a['city'], $a['district'], $a['region'], $a['ghanapost_gps']]))) ?></div><?= $edit ? $small('address_remove', (int) $a['id'], 'Remove', 'Remove this address?') : '' ?></div><?php endforeach; ?>
<?php if ($edit): ?><details><summary>Add an address</summary><?= post_form('address', choice('address_type', 'Type', ['residential' => 'Home', 'business' => 'Business', 'postal' => 'Postal']) . address_inputs([], true) . check_box('is_primary', 'This is the main address'), 'Add address') ?></details><?php endif; ?></div>
<div class="col-lg-6"><h2>Next of kin and contacts</h2><?php $list = q('SELECT * FROM customer_contacts WHERE tenant_id = ? AND customer_id = ? ORDER BY contact_type, id', [$t, $id])->fetchAll(); if ($list === []): ?><p class="k-empty">No contacts yet.</p><?php endif; foreach ($list as $x): ?><div class="d-flex justify-content-between gap-3 mb-3"><div><strong><?= e($contactTypes[$x['contact_type']]) ?></strong><br><?= e($x['full_name'] . ($x['relationship'] !== null ? ' (' . $x['relationship'] . ')' : '') . ', ' . $x['phone']) ?><?= $x['address'] !== null ? '<br>' . e($x['address']) : '' ?></div><?= $edit ? $small('contact_remove', (int) $x['id'], 'Remove', 'Remove ' . $x['full_name'] . '?') : '' ?></div><?php endforeach; ?>
<?php if ($edit): ?><details><summary>Add a contact</summary><?= post_form('contact', choice('contact_type', 'Type', $contactTypes) . field('full_name', 'Full name', '', 'text', ['required' => true, 'maxlength' => 150]) . field('relationship', 'Relationship (optional)', '', 'text', ['maxlength' => 60]) . field('contact_phone', 'Phone', '', 'tel', ['required' => true, 'maxlength' => 25]) . field('contact_address', 'Address (optional)', '', 'text', ['maxlength' => 255]), 'Add contact') ?></details><?php endif; ?></div></div></details></section>
<?php if (($me['tenant_status'] !== 'read_only' && $may('customers.approve')) || ($edit && $me['permissions']['customers.edit'] !== 'own')): ?><section class="k-panel"><details><summary>Change status, area or officer</summary><div class="row g-4 mt-1"><?php if ($may('customers.approve')): $next = ['pending' => ['active' => 'Active', 'closed' => 'Closed'], 'active' => ['inactive' => 'Inactive', 'suspended' => 'Suspended', 'closed' => 'Closed'], 'inactive' => ['active' => 'Active', 'suspended' => 'Suspended', 'closed' => 'Closed'], 'suspended' => ['active' => 'Active', 'closed' => 'Closed'], 'closed' => ['active' => 'Active']][$c['status']]; ?><div class="col-lg-6"><?= post_form('status', choice('status', 'Change status to', $next) . field('reason', 'Reason', '', 'text', ['required' => true, 'maxlength' => 500]), 'Change status', 'Change the status of ' . $c['display_name'] . '? Customers who are not active cannot make transactions.') ?></div><?php endif; ?>
<?php if ($edit && $me['permissions']['customers.edit'] !== 'own'): ?><div class="col-lg-6"><?= post_form('officer', area_inputs(gf_only() ? areas($t) : array_filter(areas($t), static fn($a) => (int) $a['branch_id'] === (int) $c['branch_id']), officers($t), ['area_id' => $c['area_id'], 'officer' => $c['assigned_officer_id']], false) . check_box('with_loans', 'Move the running loans of this customer to that officer too', true), 'Save area and officer', '', 'btn-outline-secondary') ?></div><?php endif; ?></div></details></section><?php endif; ?>
<?php elseif ($view === 'kyc'): $gaps = kyc_missing($t, $c); $docs = q('SELECT d.*, u.full_name AS uploader, r.full_name AS reviewer FROM customer_documents d LEFT JOIN users u ON u.tenant_id = d.tenant_id AND u.id = d.uploaded_by LEFT JOIN users r ON r.tenant_id = d.tenant_id AND r.id = d.reviewed_by WHERE d.tenant_id = ? AND d.customer_id = ? ORDER BY d.status = \'archived\', d.id DESC', [$t, $id])->fetchAll(); ?>
<section class="k-panel" id="documents"><div class="k-panel-head"><h2>Documents</h2><?= badge($c['kyc_status']) ?></div><?php if ($docs === []): ?><p class="k-empty">No documents yet.</p><?php else: ?><div class="table-responsive"><table class="table"><thead><tr><th>Document</th><th>Added</th><th>Status</th><th></th></tr></thead><tbody><?php foreach ($docs as $d): ?><tr><td><a href="download.php?type=customer_document&amp;id=<?= $d['id'] ?>" target="_blank" rel="noopener"><?= e(DOCUMENT_TYPES[$d['document_type']] ?? $d['document_type']) ?></a><?php $more = implode(', ', array_filter([$d['document_number'], $d['expires_on'] === null ? null : 'expires ' . show_date($d['expires_on'])])); if ($more !== ''): ?><br><small><?= e($more) ?></small><?php endif; ?></td><td><?= e(local_time($d['created_at'])) ?><br><small><?= e($d['uploader'] ?? '') ?></small></td><td><?= badge($d['status']) ?><?= $d['review_note'] !== null ? '<br><small>' . e($d['review_note']) . '</small>' : '' ?></td><td><div class="k-actions"><?php if ($review && $d['status'] === 'pending'): ?><?php if ($c['kyc_status'] === 'approved'): ?><?= post_form('document_decide', '<input type="hidden" name="row" value="' . $d['id'] . '"><input type="hidden" name="decision" value="approved">', 'Approve', '', 'btn-sm btn-primary') ?><?php endif; ?><details><summary>Reject</summary><?= post_form('document_decide', '<input type="hidden" name="row" value="' . $d['id'] . '"><input type="hidden" name="decision" value="rejected">' . field('review_note', 'Reason', '', 'text', ['required' => true, 'maxlength' => 255, 'suffix' => $d['id']]), 'Reject', '', 'btn-sm btn-outline-danger') ?></details><?php endif; ?><?= $upload && $d['status'] !== 'archived' ? $small('document_archive', (int) $d['id'], 'Archive', 'Archive this document? It stays on record but no longer counts.') : '' ?></div></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?>
<?php if ($upload): ?><details class="mt-3"<?= $docs === [] ? ' open' : '' ?>><summary>Add a document</summary><?= post_form('document', '<div class="k-grid">' . choice('document_type', 'Document', DOCUMENT_TYPES) . field('file', 'File', '', 'file', ['required' => true, 'accept' => 'image/png,image/jpeg,application/pdf'], 'JPG, PNG or PDF, up to ' . round((int) setting('upload_max_bytes', '5242880') / 1048576, 1) . ' MB') . field('document_number', 'Number (optional)', '', 'text', ['maxlength' => 80]) . field('expires_on', 'Expires on (optional)', '', 'date') . '</div>', 'Add document', '', 'btn-primary', true) ?></details><details class="mt-3"><summary><?= $c['photo_path'] === null ? 'Add a photo' : 'Change the photo' ?></summary><?= post_form('photo', '<div class="k-narrow">' . field('file', 'Photo', '', 'file', ['required' => true, 'accept' => 'image/png,image/jpeg', 'suffix' => 'photo', 'data-shrink' => 800], 'JPG or PNG, up to 2 MB') . '</div>', 'Save photo', '', 'btn-primary', true) ?></details><?php endif; ?></section>
<?php if ($c['kyc_status'] !== 'approved' || $gaps !== []): $self = is_own_customer($t, (int) $me['id'], $id); ?><section class="k-panel" id="approve"><h2>Approve KYC</h2>
<?php if ($gaps !== []): ?><p class="mb-2">Still needed:</p><ul class="k-todo"><?php foreach ($gaps as $g): ?><li><span><?= e($g) ?></span><?php if (str_starts_with($g, 'Consent')): ?><?= $edit ? post_form('consent', '<input type="hidden" name="consent_type" value="data_processing"><input type="hidden" name="granted" value="1"><input type="hidden" name="channel" value="asked by staff">', 'The customer agrees', 'Record that this customer agreed that you keep and use their personal data?', 'btn-sm btn-primary') : '' ?><?php elseif (str_contains($g, 'document')): ?><?= $upload ? '<a class="btn btn-sm btn-outline-primary" href="#documents">Add it above</a>' : '' ?><?php elseif ($edit): ?><a class="btn btn-sm btn-outline-primary" href="<?= str_contains($g, 'member') && $c['customer_type'] === 'group' ? 'group.php' : 'customer.php' ?>?id=<?= $id ?><?= in_array($g, ['Address', 'Next of kin'], true) ? '&amp;more=1#contacts' : (str_contains($g, 'member') ? '' : '&amp;edit=1#edit') ?>">Add it</a><?php endif; ?></li><?php endforeach; ?></ul>
<?php elseif ($self): ?><p class="mb-0">You cannot approve your own customer record.</p>
<?php elseif ($review): $same = possible_duplicates($t, $c, $about ?: null, $id); ?><?php if ($same !== []): ?><div class="alert alert-warning"><i class="fa-solid fa-triangle-exclamation" aria-hidden="true"></i><span>Similar customers. Check that this is not a duplicate.<span class="k-alike"><?php foreach ($same as $m): ?><?= who($m['id'], $m['display_name'], $m['customer_number'] . ', ' . $m['branch']) ?><?php endforeach; ?></span></span></div><?php endif; ?><?= post_form('decide', '<input type="hidden" name="decision" value="approved"><div class="k-narrow">' . choice('risk_rating', 'Risk rating', ['' => 'Choose', 'low' => 'Low', 'medium' => 'Medium', 'high' => 'High'], $c['risk_rating'] === 'unrated' ? '' : $c['risk_rating'], ['required' => true]) . '</div>', 'Approve KYC') ?>
<?php if ($c['kyc_status'] !== 'rejected'): ?><details class="mt-3"><summary>Do not approve</summary><?= post_form('decide', '<input type="hidden" name="decision" value="rejected"><div class="k-narrow">' . field('comment', 'What is wrong?', '', 'text', ['required' => true, 'maxlength' => 500]) . '</div>', 'Reject KYC', 'Reject the KYC of ' . $c['display_name'] . '?', 'btn-sm btn-outline-danger') ?></details><?php endif; ?>
<?php elseif ($c['kyc_status'] === 'submitted'): ?><p class="mb-0">Waiting for a decision.</p><?php elseif ($upload): ?><?= post_form('submit', '', 'Ask for approval') ?><?php endif; ?></section>
<?php else: ?><p class="form-text">KYC is approved. Risk rating: <?= e($c['risk_rating']) ?>.</p><?php endif; ?>
<section class="k-panel"><details><summary>Consent and history</summary><div class="row g-4 mt-1"><div class="col-lg-6"><h2>Consent</h2><dl class="k-facts"><?php foreach (CONSENT_TYPES as $k => $l): $x = one('SELECT x.*, u.full_name FROM customer_consents x LEFT JOIN users u ON u.tenant_id = x.tenant_id AND u.id = x.recorded_by WHERE x.tenant_id = ? AND x.customer_id = ? AND x.consent_type = ? ORDER BY x.id DESC LIMIT 1', [$t, $id, $k]); ?><dt><?= e($l) ?></dt><dd><?= $x === null ? 'Not recorded' : ($x['granted'] ? 'Yes' : 'No') . ', ' . e(local_time($x['created_at'])) . '<br><small>' . e($x['channel'] . ', recorded by ' . ($x['full_name'] ?? 'the system')) . '</small>' ?></dd><?php endforeach; ?></dl><?php if ($edit): ?><details class="mt-3"><summary>Record consent</summary><?= post_form('consent', choice('consent_type', 'Consent', CONSENT_TYPES) . choice('granted', 'Answer', ['1' => 'Yes, the customer agrees', '0' => 'No, or withdrawn']) . field('channel', 'How it was given', '', 'text', ['required' => true, 'maxlength' => 40], 'Such as Signed form or Phone call'), 'Record consent') ?></details><?php endif; ?></div>
<div class="col-lg-6"><h2>History</h2><?php $list = q('SELECT r.*, u.full_name FROM customer_kyc_reviews r JOIN users u ON u.tenant_id = r.tenant_id AND u.id = r.reviewed_by WHERE r.tenant_id = ? AND r.customer_id = ? ORDER BY r.id DESC LIMIT 20', [$t, $id])->fetchAll(); if ($list === []): ?><p class="k-empty">No decision yet.</p><?php endif; foreach ($list as $r): ?><p><strong><?= e(ucfirst($r['decision'])) ?></strong> by <?= e($r['full_name']) ?>, <?= e(local_time($r['created_at'])) ?><?= $r['risk_rating'] !== null ? '. Risk ' . e($r['risk_rating']) : '' ?><?= $r['comment'] !== null ? '<br>' . e($r['comment']) : '' ?></p><?php endforeach; ?></div></div></details></section>
<?php elseif ($view === 'accounts'): $accounts = []; if (can('savings_accounts.view')) { $s = $me['permissions']['savings_accounts.view']; [$w, $p] = $s === 'own' ? ['(a.opened_by = ? OR c.assigned_officer_id = ?)', [$me['id'], $me['id']]] : branch_filter($s, 'a.branch_id'); $accounts = q("SELECT a.*, p.name AS product, b.name AS branch, IF(a.customer_id = ?, NULL, c.display_name) AS shared FROM savings_accounts a JOIN savings_products p ON p.tenant_id = a.tenant_id AND p.id = a.savings_product_id JOIN branches b ON b.tenant_id = a.tenant_id AND b.id = a.branch_id JOIN customers c ON c.tenant_id = a.tenant_id AND c.id = a.customer_id WHERE a.tenant_id = ? AND (a.customer_id = ? OR a.customer_id IN (SELECT customer_id FROM customer_members WHERE tenant_id = ? AND member_customer_id = ? AND left_on IS NULL)) AND $w ORDER BY a.status = 'closed', a.id", [$id, $t, $id, $t, $id, ...$p])->fetchAll(); } ?>
<section class="k-panel"><div class="k-panel-head"><h2><?= can('savings_accounts.create') ? 'Accounts' : 'Guaranteed fund' ?></h2><?php if ($open && can('savings_accounts.create') && in_array('savings', $me['modules'], true)): ?><a class="btn btn-primary" href="savings_open.php?customer=<?= $id ?>">Open account</a><?php endif; ?></div><?php if ($accounts === []): ?><p class="k-empty">No accounts<?= can('savings_accounts.view') ? '' : ' that you can see' ?>.</p><?php else: ?><div class="table-responsive"><table class="table"><thead><tr><th>Account</th><th>Product</th><th>Branch</th><th>Status</th><th class="k-num">Balance</th></tr></thead><tbody><?php foreach ($accounts as $a): ?><tr><td><a href="savings_account.php?id=<?= $a['id'] ?>"><?= e($a['account_number']) ?></a><?= $a['shared'] !== null ? '<br><small>' . e($a['shared']) . '</small>' : '' ?></td><td><?= e($a['product']) ?></td><td><?= e($a['branch']) ?></td><td><?= badge($a['status']) ?></td><td class="k-num"><?= e(money($a['ledger_balance'], $a['currency'])) ?><?= bccomp($a['hold_amount'], '0', 4) > 0 ? '<br><small>' . e(money($a['hold_amount'], $a['currency'])) . ' held</small>' : '' ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section>
<?php if (can('fixed_deposits.view') && (in_array('fixed_deposits', $me['modules'], true) || one('SELECT id FROM fixed_deposits WHERE tenant_id = ? AND customer_id = ? LIMIT 1', [$t, $id]) !== null)): [$w, $p] = $me['permissions']['fixed_deposits.view'] === 'own' ? ['(d.opened_by = ? OR c.assigned_officer_id = ?)', [$me['id'], $me['id']]] : branch_filter($me['permissions']['fixed_deposits.view'], 'd.branch_id'); $held = q("SELECT d.*, p.name AS product FROM fixed_deposits d JOIN customers c ON c.tenant_id = d.tenant_id AND c.id = d.customer_id JOIN fixed_deposit_products p ON p.tenant_id = d.tenant_id AND p.id = d.fixed_deposit_product_id WHERE d.tenant_id = ? AND d.customer_id = ? AND $w ORDER BY d.status IN ('active','matured','pending') DESC, d.id DESC LIMIT 50", [$t, $id, ...$p])->fetchAll(); ?>
<section class="k-panel"><div class="k-panel-head"><h2>Fixed deposits</h2><?php if ($open && can('fixed_deposits.create') && in_array('fixed_deposits', $me['modules'], true)): ?><a class="btn btn-primary" href="deposit_open.php?customer=<?= $id ?>">Open fixed deposit</a><?php endif; ?></div><?php if ($held === []): ?><p class="k-empty">No fixed deposits.</p><?php else: ?><div class="table-responsive"><table class="table"><thead><tr><th>Deposit</th><th>Product</th><th>Matures</th><th>Status</th><th class="k-num">Principal</th></tr></thead><tbody><?php foreach ($held as $d): ?><tr><td><a href="fixed_deposit.php?id=<?= $d['id'] ?>"><?= e($d['deposit_number']) ?></a></td><td><?= e($d['product']) ?></td><td><?= $d['status'] === 'pending' ? '-' : e(show_date($d['maturity_date'])) ?></td><td><?= badge($d['status']) ?></td><td class="k-num"><?= e(money($d['principal'], $d['currency'])) ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section><?php endif; ?>
<?php if (can('susu_accounts.view') && (in_array('susu', $me['modules'], true) || one('SELECT id FROM susu_accounts WHERE tenant_id = ? AND customer_id = ? LIMIT 1', [$t, $id]) !== null)): [$w, $p] = $me['permissions']['susu_accounts.view'] === 'own' ? ['(a.opened_by = ? OR a.route_id IN (SELECT route_id FROM collector_assignments WHERE tenant_id = a.tenant_id AND collector_user_id = ? AND assigned_to IS NULL))', [$me['id'], $me['id']]] : branch_filter($me['permissions']['susu_accounts.view'], 'a.branch_id'); $susu = q("SELECT a.*, p.name AS product, r.name AS route FROM susu_accounts a JOIN susu_products p ON p.tenant_id = a.tenant_id AND p.id = a.susu_product_id LEFT JOIN collection_routes r ON r.tenant_id = a.tenant_id AND r.id = a.route_id WHERE a.tenant_id = ? AND a.customer_id = ? AND $w ORDER BY a.status = 'closed', a.id", [$t, $id, ...$p])->fetchAll(); ?>
<section class="k-panel"><div class="k-panel-head"><h2>Susu accounts</h2><?php if ($open && can('susu_accounts.create') && in_array('susu', $me['modules'], true) && in_array($c['customer_type'], ['individual', 'corporate'], true)): ?><a class="btn btn-primary" href="susu_open.php?customer=<?= $id ?>">Open susu account</a><?php endif; ?></div><?php if ($susu === []): ?><p class="k-empty">No susu accounts.</p><?php else: ?><div class="table-responsive"><table class="table"><thead><tr><th>Account</th><th>Product</th><th>Route</th><th>Status</th><th class="k-num">Balance</th></tr></thead><tbody><?php foreach ($susu as $a): ?><tr><td><a href="susu_account.php?id=<?= $a['id'] ?>"><?= e($a['account_number']) ?></a></td><td><?= e($a['product']) ?></td><td><?= e($a['route'] ?? 'Pays at the branch') ?></td><td><?= badge($a['status']) ?></td><td class="k-num"><?= e(money($a['balance'], $a['currency'])) ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section><?php endif; ?>
<?php if (can('loans.view') || can('loan_applications.view')): $apps = []; $loans = []; if (can('loans.view')) { [$w, $p] = $me['permissions']['loans.view'] === 'own' ? ['l.officer_user_id = ?', [$me['id']]] : branch_filter($me['permissions']['loans.view'], 'l.branch_id'); $loans = q("SELECT l.*, p.name AS product, IF(l.customer_id = ?, NULL, c.display_name) AS other FROM loans l JOIN loan_products p ON p.tenant_id = l.tenant_id AND p.id = l.loan_product_id JOIN customers c ON c.tenant_id = l.tenant_id AND c.id = l.customer_id WHERE l.tenant_id = ? AND (l.customer_id = ? OR l.loan_application_id IN (SELECT loan_application_id FROM loan_guarantors WHERE tenant_id = ? AND customer_id = ? AND status = 'verified')) AND $w ORDER BY l.id DESC", [$id, $t, $id, $t, $id, ...$p])->fetchAll(); } if (can('loan_applications.view')) { [$w, $p] = $me['permissions']['loan_applications.view'] === 'own' ? ['(a.assigned_officer_id = ? OR a.created_by = ?)', [$me['id'], $me['id']]] : branch_filter($me['permissions']['loan_applications.view'], 'a.branch_id'); $apps = q("SELECT a.* FROM loan_applications a WHERE a.tenant_id = ? AND a.customer_id = ? AND a.status IN ('draft','submitted','in_review') AND $w ORDER BY a.id DESC", [$t, $id, ...$p])->fetchAll(); } if (in_array('loans', $me['modules'], true) || $loans !== []): ?>
<section class="k-panel"><div class="k-panel-head"><div><h2>Loans</h2><small>Loan repayment account <?= e($c['loan_account_number'] ?? '-') ?></small></div><?php if (can('loan_applications.create') && in_array('loans', $me['modules'], true) && in_array($c['status'], ['active', 'pending'], true)): ?><a class="btn btn-primary" href="<?= $c['customer_type'] === 'group' && gf_only() ? 'group_apply.php?group=' : 'loan_apply.php?customer=' ?><?= $id ?>">Apply for a loan</a><?php endif; ?></div><?php if ($loans === [] && $apps === []): ?><p class="k-empty">No loans.</p><?php else: ?><div class="table-responsive"><table class="table"><thead><tr><th>Loan</th><th>Product</th><th>Status</th><th class="k-num">Lent</th><th class="k-num">Principal owed</th></tr></thead><tbody><?php foreach ($apps as $a): ?><tr><td><a href="loan_application.php?id=<?= $a['id'] ?>"><?= e($a['application_number']) ?></a></td><td>Application</td><td><?= badge($a['status']) ?></td><td class="k-num"><?= e(money($a['requested_amount'], $c['currency'] ?? '')) ?></td><td class="k-num">-</td></tr><?php endforeach; foreach ($loans as $a): ?><tr><td><a href="loan.php?id=<?= $a['id'] ?>"><?= e($a['loan_number']) ?></a><?= $a['other'] !== null ? '<br><small>Guarantor for ' . e($a['other']) . '</small>' : '' ?></td><td><?= e($a['product']) ?></td><td><?= $a['status'] === 'pending_disbursement' ? '<span class="k-status is-warn">Ready to pay out</span><br>' . ($a['other'] === null ? payout_way($t, $a) : '') : badge($a['status']) ?><?= $a['days_overdue'] > 0 && $a['status'] === 'in_arrears' ? '<br><small>' . (int) $a['days_overdue'] . ' days overdue</small>' : '' ?></td><td class="k-num"><?= e(money($a['principal_amount'], $a['currency'])) ?></td><td class="k-num<?= bccomp((string) $a['principal_outstanding'], '0', 4) > 0 ? ' k-bad' : '' ?>"><?= e(money($a['principal_outstanding'], $a['currency'])) ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section><?php endif; endif; ?>
<?php if (can('loan_applications.view')): [$w, $p] = application_filter($me['permissions']['loan_applications.view']); $gs = q("SELECT g.full_name, g.phone, g.relationship, g.guaranteed_amount, g.status, g.customer_id, a.id AS app, a.application_number FROM loan_guarantors g JOIN loan_applications a ON a.tenant_id = g.tenant_id AND a.id = g.loan_application_id WHERE g.tenant_id = ? AND a.customer_id = ? AND $w ORDER BY g.id DESC LIMIT 50", [$t, $id, ...$p])->fetchAll(); $cs = can('loan_collateral.view') ? q("SELECT s.collateral_type, s.description, s.status, a.id AS app, a.application_number FROM loan_collateral s JOIN loan_applications a ON a.tenant_id = s.tenant_id AND a.id = s.loan_application_id WHERE s.tenant_id = ? AND a.customer_id = ? AND $w ORDER BY s.id DESC LIMIT 50", [$t, $id, ...$p])->fetchAll() : []; if ($gs !== [] || $cs !== []): ?><section class="k-panel"><h2>Guarantors and collateral</h2><div class="table-responsive"><table class="table"><thead><tr><th>What</th><th>Details</th><th>Application</th><th>Status</th></tr></thead><tbody><?php foreach ($gs as $g): ?><tr><td><?= who($g['customer_id'], $g['full_name'], $g['relationship']) ?></td><td><?= e($g['phone']) ?><?= bccomp($g['guaranteed_amount'], '0', 4) > 0 ? '<br><small>Guarantees ' . e(money($g['guaranteed_amount'], $day['currency'])) . '</small>' : '' ?></td><td><a href="loan_application.php?id=<?= $g['app'] ?>&amp;view=security"><?= e($g['application_number']) ?></a></td><td><?= badge($g['status']) ?></td></tr><?php endforeach; foreach ($cs as $g): ?><tr><td><?= e(ucfirst(str_replace('_', ' ', $g['collateral_type']))) ?></td><td><?= e($g['description']) ?></td><td><a href="loan_application.php?id=<?= $g['app'] ?>&amp;view=security"><?= e($g['application_number']) ?></a></td><td><?= badge($g['status']) ?></td></tr><?php endforeach; ?></tbody></table></div></section><?php endif; endif; ?>
<?php $in = q('SELECT c.id, c.display_name, c.customer_number, c.customer_type, m.member_role FROM customer_members m JOIN customers c ON c.tenant_id = m.tenant_id AND c.id = m.customer_id WHERE m.tenant_id = ? AND m.member_customer_id = ? AND m.left_on IS NULL', [$t, $id])->fetchAll(); if ($in !== []): ?><section class="k-panel"><h2>Member of</h2><ul class="k-rows"><?php foreach ($in as $m): ?><li><?= who($m['id'], $m['display_name'], $m['customer_number'] . ($m['member_role'] !== null ? ', ' . $m['member_role'] : ''), ($m['customer_type'] === 'group' ? 'group.php?id=' : 'customer.php?id=') . $m['id']) ?></li><?php endforeach; ?></ul></section><?php endif; ?>
<?php elseif ($view === 'credit'): [$w, $p] = $me['permissions']['loans.view'] === 'own' ? ['l.officer_user_id = ?', [$me['id']]] : branch_filter($me['permissions']['loans.view'], 'l.branch_id'); $past = credit_history($t, $id, $day['business_date'], $w, $p); $cur = $day['currency']; ?>
<?php if ($past === []): ?><section class="k-panel"><h2>Credit history</h2><p class="k-empty">This customer has not received a loan yet.</p></section><?php else:
$sum = static fn(string $k): string => array_reduce($past, static fn($a, $l) => bcadd($a, (string) $l[$k], 4), '0'); $runs = array_filter($past, static fn($l) => in_array($l['status'], ['active', 'in_arrears'], true)); $lost = count(array_filter($past, static fn($l) => $l['status'] === 'written_off')); $share = credit_share($past); $all = array_sum(array_map(static fn($l) => $l['good'] + $l['late'] + $l['open'], $past)); $days = static fn(int $n): string => $n . ($n === 1 ? ' day' : ' days'); $bad = bccomp($sum('behind'), '0', 4) > 0;
figure_cards([['Loans received', number_format(count($past)), 'hand-holding-dollar', 'violet', implode(', ', array_filter([$runs !== [] ? count($runs) . ' running' : '', ($n = count($past) - count($runs) - $lost) > 0 ? $n . ' finished' : '', $lost > 0 ? $lost . ' written off' : ''])), $lost > 0 ? 'bad' : ''], ['Borrowed in all', money($sum('principal_amount'), $cur), 'coins', 'blue', money($sum('repaid'), $cur) . ' repaid'], ['Still owed', money($sum('owes'), $cur), 'scale-unbalanced', bccomp($sum('owes'), '0', 4) > 0 ? 'red' : 'green', $bad ? money($sum('behind'), $cur) . ' of it is late' : 'Nothing is late', $bad ? 'bad' : 'good', bccomp($sum('owes'), '0', 4) > 0 ? 'k-bad' : ''], ['Paid on time', $share === null ? '-' : $share . '%', 'calendar-check', $share === null ? 'ink' : ($share === 100 ? 'green' : ($bad ? 'red' : 'amber')), $share === null ? 'No instalment was due yet' : array_sum(array_column($past, 'good')) . ' of ' . $all . ($all === 1 ? ' instalment' : ' instalments')]]);
foreach (['Current loans' => $runs, 'Past loans' => array_filter($past, static fn($l) => !in_array($l['status'], ['active', 'in_arrears'], true))] as $head => $group): if ($group === []) { continue; } ?>
<section class="k-panel k-credit"><div class="k-panel-head"><h2><?= $head ?></h2><?php if ($head === 'Current loans' || $runs === []): ?><button type="button" class="btn btn-sm btn-outline-secondary k-noprint" data-print>Print</button><?php endif; ?></div><div class="table-responsive"><table class="table"><thead><tr><th>Loan</th><th>Received</th><th class="k-num">Borrowed (<?= e($cur) ?>)</th><th class="k-num">Repaid (<?= e($cur) ?>)</th><th class="k-num">Still owed (<?= e($cur) ?>)</th><th>On time</th><th>Performance</th></tr></thead><tbody>
<?php foreach ($group as $l): [$tone, $says] = credit_words($l); $n = $l['good'] + $l['late'] + $l['open']; $notes = array_filter([$l['open'] > 0 ? $l['open'] . ($l['open'] === 1 ? ' instalment' : ' instalments') . ' not fully paid, ' . money($l['behind'], $cur) : '', $l['worst'] > $l['days'] ? 'Longest delay ' . $days($l['worst']) : '', bccomp($l['penalties'], '0', 4) > 0 ? 'Penalties ' . money($l['penalties'], $cur) : '', bccomp($l['from_gf'], '0', 4) > 0 ? money($l['from_gf'], $cur) . ' was paid from the guaranteed fund' : '', $l['replanned'] !== null ? 'New repayment plan on ' . show_date($l['replanned']) : '']); ?>
<tr class="k-loan"><td><a href="loan.php?id=<?= $l['id'] ?>"><?= e($l['loan_number']) ?></a><br><small><?= e($l['product']) ?></small></td><td data-label="Received"><?= e(show_date($l['disbursed_on'])) ?><br><small><?= e($l['closed_on'] !== null ? 'Ended ' . show_date($l['closed_on']) : 'Ends ' . show_date($l['matures_on'])) ?></small></td><td class="k-num" data-label="Borrowed"><?= e(money($l['principal_amount'])) ?></td><td class="k-num k-bad" data-label="Repaid"><?= e(money($l['repaid'])) ?></td><td data-label="Still owed" class="k-num<?= bccomp($l['owes'], '0', 4) > 0 ? ' k-bad' : '' ?>"><strong><?= e(money($l['owes'])) ?></strong></td><td data-label="On time"><?= $n === 0 ? '-' : '<strong>' . credit_share([$l]) . '%</strong><br><small>' . $l['good'] . ' of ' . $n . '</small>' ?></td><td class="k-wrap-cell"><span class="k-status<?= $tone === '' ? '' : " is-$tone" ?>"><?= e($says) ?></span><?php foreach ($notes as $x): ?><br><small><?= e($x) ?></small><?php endforeach; ?></td></tr>
<?php if ($l['items'] !== []): ?><tr class="k-more k-noprint"><td colspan="7"><details><summary>Instalments of loan <?= e($l['loan_number']) ?></summary><table class="table"><thead><tr><th>No.</th><th>Due</th><th>Paid</th><th>Result</th><th class="k-num">Amount (<?= e($cur) ?>)</th></tr></thead><tbody><?php foreach ($l['items'] as $i): ?><tr><td><?= $i['no'] === 0 ? 'Payoff' : $i['no'] ?><?= $i['old'] ? ' <small>old plan</small>' : '' ?></td><td><?= e(show_date($i['due'])) ?></td><td><?= $i['paid_on'] !== null ? e(show_date($i['paid_on'])) : (bccomp($i['paid'], '0', 4) > 0 ? e(money($i['paid'])) . ' so far' : '-') ?></td><td><span class="k-status is-<?= ['good' => 'good', 'late' => 'warn', 'open' => 'bad'][$i['kind']] ?>"><?= $i['kind'] === 'good' ? 'On time' : e($days($i['late']) . ' late' . ($i['moved'] ? ($l['status'] === 'closed' ? ', settled at the end' : ', moved to the new plan') : ($i['kind'] === 'open' ? (bccomp($i['paid'], '0', 4) > 0 ? ', partly paid' : ', not paid') : ''))) ?></span></td><td class="k-num k-bad"><?= e(money($i['amount'])) ?></td></tr><?php endforeach; ?></tbody></table></details></td></tr><?php endif; ?>
<?php endforeach; ?></tbody></table></div></section>
<?php endforeach; ?><p class="form-text">An instalment is on time when it is paid on or before its due date. Instalments that are not due yet are not counted. Repaid includes interest and charges.</p><?php endif; ?>
<?php elseif ($view === 'notes'): $notes = q('SELECT n.*, u.full_name FROM customer_notes n JOIN users u ON u.tenant_id = n.tenant_id AND u.id = n.created_by WHERE n.tenant_id = ? AND n.customer_id = ? AND (n.is_sensitive = 0 OR n.created_by = ? OR ? = 1) ORDER BY n.id DESC LIMIT 100', [$t, $id, $me['id'], $sensitive ? 1 : 0])->fetchAll(); ?>
<?php if ($me['tenant_status'] !== 'read_only' && $may('customer_notes.create')): ?><section class="k-panel"><?= post_form('note', field('note', 'New note', '', 'textarea', ['required' => true, 'maxlength' => 5000, 'rows' => 3]) . check_box('is_sensitive', 'Sensitive: only managers and I can read it'), 'Add note') ?></section><?php endif; ?>
<section class="k-panel"><h2>Notes</h2><?php if ($notes === []): ?><p class="k-empty">No notes.</p><?php endif; foreach ($notes as $n): ?><article class="mb-4"><div class="k-pre"><?= e($n['note']) ?></div><small><?= e($n['full_name'] . ', ' . local_time($n['created_at'])) ?><?= $n['is_sensitive'] ? ', sensitive' : '' ?></small></article><?php endforeach; ?></section>
<?php else: $list = q("SELECT action, actor_name, reason, created_at FROM audit_logs WHERE tenant_id = ? AND target_type = 'customer' AND target_id = ? AND result = 'success' ORDER BY id DESC LIMIT 100", [$t, (string) $id])->fetchAll(); ?>
<section class="k-panel"><h2>Activity</h2><?php if ($list === []): ?><p class="k-empty">Nothing recorded yet.</p><?php else: ?><div class="table-responsive"><table class="table"><thead><tr><th>When</th><th>What</th><th>Who</th><th>Reason</th></tr></thead><tbody><?php foreach ($list as $x): ?><tr><td><?= e(local_time($x['created_at'])) ?></td><td><?= e(ucfirst(str_replace(['customer.', '_', 'kyc'], ['', ' ', 'KYC'], $x['action']))) ?></td><td><?= e($x['actor_name'] ?? 'System') ?></td><td><?= e($x['reason'] ?? '-') ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section>
<?php endif; ?>
<?php
page_end();

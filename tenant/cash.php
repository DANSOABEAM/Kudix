<?php
declare(strict_types=1);
/**
 * KUDIX MICRO BANKING: tenant/cash.php
 * Vaults and tills: set-up, limits, officers, opening cash and till differences. Cash moves under Vault.
 * Permission: tellers.*, cash.*, teller_sessions.view and .approve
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

// KUDIX:BLOCK TILLS START
// The tills of the officers. With the three roles, only the General Manager or the accountant opens and closes a till; the officer works with it.

/** Every till that the signed-in person may open: its officer, the cash in it and whether it is open now. */
function tills_now(int $t): array
{
    $s = $GLOBALS['kudixAccount']['permissions']['teller_sessions.approve'] ?? 'own'; if ($s === 'own') { return []; } [$w, $p] = branch_filter($s, 'l.branch_id');
    return q("SELECT l.id, l.user_id, l.deposit_limit, l.withdrawal_limit, c.name AS till, c.balance, u.full_name, b.name AS branch, b.status AS branch_status, s.status, s.opened_at, s.business_date, o.full_name AS opener, (SELECT GROUP_CONCAT(a.name ORDER BY a.name SEPARATOR ', ') FROM areas a WHERE a.tenant_id = l.tenant_id AND a.cashier_user_id = l.user_id AND a.is_active = 1) AS areas FROM tellers l JOIN cash_accounts c ON c.tenant_id = l.tenant_id AND c.id = l.cash_account_id AND c.is_active = 1 JOIN users u ON u.tenant_id = l.tenant_id AND u.id = l.user_id AND u.status = 'active' JOIN branches b ON b.tenant_id = l.tenant_id AND b.id = l.branch_id LEFT JOIN teller_sessions s ON s.tenant_id = l.tenant_id AND s.teller_id = l.id AND s.status <> 'closed' LEFT JOIN users o ON o.tenant_id = s.tenant_id AND o.id = s.opened_by WHERE l.tenant_id = ? AND l.status = 'active' AND $w ORDER BY b.is_head_office DESC, b.name, u.full_name, l.id", [$t, ...$p])->fetchAll();
}
/** Whether a till has the limits it needs. With the three roles any amount may be received, and a payout limit of zero means that nothing is paid out of the till. */
function till_limits_set(array $l): bool { return gf_only() || (bccomp($l['deposit_limit'], '0', 4) > 0 && bccomp($l['withdrawal_limit'], '0', 4) > 0); }
/** Why a closed till cannot be opened, or nothing. */
function till_blocked(array $l): string { return $l['branch_status'] !== 'active' ? 'The branch is closed' : (till_limits_set($l) ? '' : 'Set its limits first'); }
/** Opens one till for its officer, with the cash that is in it. $seen is the amount that stood on the screen. */
function open_till(int $t, array $day, int $teller, string $seen): void
{
    $me = $GLOBALS['kudixAccount']; $s = $me['permissions']['teller_sessions.approve'] ?? 'own'; $l = one("SELECT l.*, u.full_name FROM tellers l JOIN users u ON u.tenant_id = l.tenant_id AND u.id = l.user_id AND u.status = 'active' WHERE l.tenant_id = ? AND l.id = ? AND l.status = 'active'", [$t, $teller]);
    need($l !== null && ($s === 'tenant' || ($s === 'branch' && in_array((int) $l['branch_id'], my_branches(), true))), 'That till was not found.'); $cash = lock_cash($t, (int) $l['cash_account_id']); need_open_branch($t, (int) $l['branch_id']);
    need(till_limits_set($l), 'Set the deposit and withdrawal limits of ' . $cash['name'] . ' first.');
    $stop = till_stopped($t, (int) $cash['id'], $day['business_date']); need($stop === null, $cash['name'] . ': ' . lcfirst((string) $stop));
    need(one("SELECT id FROM teller_sessions WHERE tenant_id = ? AND teller_id = ? AND status IN ('open','pending_close')", [$t, $l['id']]) === null, $cash['name'] . ' is already open.'); need($seen === $cash['balance'], 'The cash in ' . $cash['name'] . ' is now ' . money($cash['balance'], $day['currency']) . '. Check it and open the till again.');
    q("INSERT INTO teller_sessions (tenant_id, branch_id, teller_id, session_number, business_date, opening_balance, opened_at, opened_by) VALUES (?,?,?,?,?,?, UTC_TIMESTAMP(), ?)", [$t, $l['branch_id'], $l['id'], tenant_number($t, 'session', 'TS-'), $day['business_date'], $cash['balance'], $me['id']]);
    audit('till.opened', 'success', ['branch_id' => $l['branch_id'], 'target_type' => 'teller_session', 'target_id' => (int) $GLOBALS['db']->lastInsertId(), 'after' => ['opening' => $cash['balance'], 'date' => $day['business_date'], 'cashier' => $l['full_name']]]);
    if ((int) $l['user_id'] !== (int) $me['id']) { notify_user($t, (int) $l['user_id'], 'Your till is open', $me['full_name'] . ' opened your till for ' . show_date($day['business_date']) . ' with ' . money($cash['balance'], $day['currency']) . ' in it. You can take money now.', 'take_deposit.php'); }
}
/** The tills side by side, each with its button. The forms are handled by cash.php; $back is the page to return to. */
function tills_panel(int $t, string $currency, string $date, string $zone, string $back = ''): void
{
    $me = $GLOBALS['kudixAccount']; $all = tills_now($t); if ($all === []) { return; } $early = $date > (new DateTimeImmutable('now', new DateTimeZone($zone)))->format('Y-m-d'); $may = $me['tenant_status'] !== 'read_only' && in_array('savings', $me['modules'], true);
    $row = static fn(string $k, string $v): string => '<input type="hidden" name="' . $k . '" value="' . e($v) . '">'; $to = $row('back', $back); $shut = array_values(array_filter($all, static fn($l) => $l['status'] === null && till_blocked($l) === '')); $n = count(array_filter($all, static fn($l) => $l['status'] !== null)); $held = '0'; $seen = []; foreach ($shut as $l) { $held = bcadd($held, $l['balance'], 4); $seen[] = $l['id'] . ':' . $l['balance']; }
    $form = static fn(string $do, string $body, string $button, string $ask, string $class): string => str_replace('method="post"', 'method="post" action="cash.php"', post_form($do, $body . $to, $button, $ask, $class));
    echo '<section class="k-panel" id="tills" data-live="tills"><div class="k-panel-head"><h2>Tills <small class="k-count-of">' . $n . ' of ' . count($all) . ' open</small></h2>' . ($may && count($shut) > 1 ? $form('open_tills', $row('seen', implode(',', $seen)), 'Open all tills', 'Open ' . count($shut) . ' tills for ' . show_date($date) . '? Together they hold ' . money($held, $currency) . '.', 'btn-sm btn-primary') : '') . '</div>';
    if ($early) { echo '<p class="k-quiet mb-2">The business date is ' . e(show_date($date)) . ', ahead of today. Everything the officers enter gets that date.</p>'; } echo '<ul class="k-tills">';
    foreach ($all as $l) {
        $why = till_blocked($l); $on = $l['status'] !== null; $old = $on && $l['business_date'] !== $date;
        echo '<li class="' . ($on ? 'is-open' : '') . '"><span class="k-face is-f' . crc32($l['full_name']) % 5 . '" aria-hidden="true">' . e(initials($l['full_name'])) . '</span><span class="k-who-text"><strong>' . e($l['full_name']) . '</strong><small class="k-one-line" title="' . e($l['areas'] ?? '') . '">' . e($l['areas'] ?? $l['branch']) . '</small><small>' . e(money($l['balance'], $currency)) . ' in the till</small></span>'
            . ($on ? '<span class="k-status is-' . ($l['status'] === 'open' && !$old ? 'good' : 'warn') . '" title="' . e('Opened by ' . ($l['opener'] ?? 'the officer') . ' at ' . local_time($l['opened_at'], 'H:i')) . '">' . e($l['status'] !== 'open' ? 'Being counted' : ($old ? 'Open since ' . show_date($l['business_date']) : 'Open')) . '</span>' : ($why !== '' ? '<span class="k-quiet">' . e($why) . '</span>' : ($may ? $form('open_till', $row('row', (string) $l['id']) . $row('seen', $l['balance']), 'Open till', 'Open the till of ' . $l['full_name'] . ' with ' . money($l['balance'], $currency) . ' in it' . ($early ? ', for ' . show_date($date) : '') . '?', 'btn-sm btn-primary') : '<span class="k-status">Closed</span>'))) . '</li>';
    }
    echo '</ul></section>';
}
// KUDIX:BLOCK TILLS END

// KUDIX:BLOCK SPREADSHEET START
// Excel and CSV files. Reads the first sheet of a workbook, and makes a workbook to fill in. Needs no PHP extension beyond the standard ones.

const SHEET_ROWS = 5001;

/** Reads one entry of a zip file whose listing was already checked. */
function zip_entry(string $zip, array $list, string $name): ?string
{
    if (!isset($list[$name])) { return null; }
    [$method, $crc, $packed, $size, $at] = $list[$name]; need($size <= 25 * 1024 * 1024, 'The workbook is too large. Save only the sheet you need.');
    need(substr($zip, $at, 4) === "PK\x03\x04" && strlen($zip) >= $at + 30, 'The Excel file is damaged.'); $h = unpack('vn/vx', $zip, $at + 26); $raw = substr($zip, $at + 30 + $h['n'] + $h['x'], $packed);
    $out = $method === 0 ? $raw : ($method === 8 ? @gzinflate($raw, max(1, $size)) : false); need(is_string($out) && strlen($out) === $size && crc32($out) === $crc, 'The Excel file is damaged.'); return $out;
}
/** Opens one XML part. Document types are refused, so a file can never pull in other content. */
function sheet_xml(string $xml): XMLReader
{
    need(!str_contains($xml, "\0") && stripos($xml, '<!DOCTYPE') === false && stripos($xml, '<!ENTITY') === false, 'The Excel file is not accepted. Save it again in Excel as a new workbook.');
    $r = new XMLReader(); need($r->XML($xml, null, LIBXML_NONET | LIBXML_COMPACT | LIBXML_NOERROR | LIBXML_NOWARNING), 'The Excel file is damaged.'); return $r;
}
/** Number as plain text: no exponent and no rounding noise. */
function sheet_number(string $v): string { if (preg_match('/^-?\d{1,15}(\.\d{1,8})?$/', $v)) { return $v; } if (!is_numeric($v)) { return $v; } $x = number_format((float) $v, 8, '.', ''); $x = rtrim(rtrim($x, '0'), '.'); return $x === '-0' || $x === '' ? '0' : $x; }
/**
 * Reads an uploaded .xlsx or .csv file. Returns [row number => [cell text, ...]] without empty rows. Dates come back as Y-m-d.
 * Formulas are never run: the value that Excel saved is used.
 */
function read_sheet(string $path): array
{
    $text = (string) file_get_contents($path); $rows = [];
    need(!str_starts_with($text, "\xD0\xCF\x11\xE0"), 'This is an old Excel file, or it has a password. In Excel choose Save as, then Excel workbook (.xlsx) without a password.');
    if (!str_starts_with($text, "PK\x03\x04")) {
        if (str_starts_with($text, "\xFF\xFE")) { $text = mb_convert_encoding(substr($text, 2), 'UTF-8', 'UTF-16LE'); } elseif (str_starts_with($text, "\xEF\xBB\xBF")) { $text = substr($text, 3); }
        need(!str_contains($text, "\0") && !str_starts_with($text, '%PDF') && !str_starts_with(ltrim($text), '<'), 'This is not an Excel or CSV file.'); if (!mb_check_encoding($text, 'UTF-8')) { $text = mb_convert_encoding($text, 'UTF-8', 'Windows-1252'); }
        $all = substr($text, 0, 4000); $sep = ','; foreach ([';', "\t"] as $x) { if (substr_count($all, $x) > substr_count($all, $sep)) { $sep = $x; } }
        $f = fopen('php://temp', 'r+'); fwrite($f, $text); rewind($f); $n = 0;
        while (($row = fgetcsv($f, null, $sep, '"', '')) !== false) { $n++; if ($row === [null] || trim(implode('', $row)) === '') { continue; } $rows[$n] = array_map(static fn($v) => trim((string) $v), array_slice($row, 0, 100)); need(count($rows) <= SHEET_ROWS, 'The file has more than 5,000 rows. Split it.'); }
        fclose($f); return $rows;
    }
    // The listing at the end of the zip file says where each part is.
    $end = strrpos(substr($text, -66000), "PK\x05\x06"); need($end !== false, 'The Excel file is damaged.'); $end += max(0, strlen($text) - 66000); need(strlen($text) >= $end + 22, 'The Excel file is damaged.');
    $e = unpack('vcount/Vsize/Vat', $text, $end + 10); $at = $e['at']; $list = []; need($e['count'] <= 2000, 'The workbook has too many parts.');
    for ($i = 0; $i < $e['count']; $i++) { need(substr($text, $at, 4) === "PK\x01\x02" && strlen($text) >= $at + 46, 'The Excel file is damaged.'); $h = unpack('vflag/vmethod/x4/Vcrc/Vpacked/Vsize/vname/vextra/vnote/x8/Vplace', $text, $at + 8); need(($h['flag'] & 1) === 0, 'The Excel file has a password. Save it without one.'); $list[substr($text, $at + 46, $h['name'])] = [$h['method'], $h['crc'], $h['packed'], $h['size'], $h['place']]; $at += 46 + $h['name'] + $h['extra'] + $h['note']; }
    $book = zip_entry($text, $list, 'xl/workbook.xml'); $links = zip_entry($text, $list, 'xl/_rels/workbook.xml.rels'); need($book !== null && $links !== null, 'This is not an Excel workbook (.xlsx).');
    // First visible sheet, and whether dates count from 1904.
    $id = null; $old = false; $r = sheet_xml($book); while (@$r->read()) { if ($r->nodeType !== XMLReader::ELEMENT) { continue; } if ($r->localName === 'workbookPr') { $old = in_array($r->getAttribute('date1904'), ['1', 'true'], true); } if ($r->localName === 'sheet' && $id === null && !in_array($r->getAttribute('state'), ['hidden', 'veryHidden'], true)) { $id = $r->getAttributeNs('id', 'http://schemas.openxmlformats.org/officeDocument/2006/relationships') ?? $r->getAttributeNs('id', 'http://purl.oclc.org/ooxml/officeDocument/relationships'); } }
    $file = null; $r = sheet_xml($links); while (@$r->read()) { if ($r->nodeType === XMLReader::ELEMENT && $r->localName === 'Relationship' && $r->getAttribute('Id') === $id && $r->getAttribute('TargetMode') !== 'External') { $to = (string) $r->getAttribute('Target'); $file = str_starts_with($to, '/') ? substr($to, 1) : 'xl/' . $to; } }
    $xml = $file === null ? null : zip_entry($text, $list, $file); need($xml !== null, 'The first sheet of the workbook could not be read.');
    // Shared texts, and which cell styles are dates.
    $shared = []; $part = zip_entry($text, $list, 'xl/sharedStrings.xml'); if ($part !== null) { $r = sheet_xml($part); $now = null; $skip = false; $whole = false; while (@$r->read()) { $n = $r->localName; if ($n === 'sst' && ($r->nodeType === XMLReader::END_ELEMENT || $r->isEmptyElement)) { $whole = true; } if ($r->nodeType === XMLReader::ELEMENT) { if ($n === 'si') { $now = ''; if ($r->isEmptyElement) { $shared[] = ''; $now = null; } } elseif ($n === 'rPh') { $skip = !$r->isEmptyElement; } elseif ($n === 't' && !$skip && $now !== null) { $now .= $r->readString(); } } elseif ($r->nodeType === XMLReader::END_ELEMENT) { if ($n === 'si') { $shared[] = (string) $now; $now = null; } elseif ($n === 'rPh') { $skip = false; } } } need($whole, 'The Excel file is damaged.'); }
    $own = []; $date = []; $part = zip_entry($text, $list, 'xl/styles.xml'); if ($part !== null) { $r = sheet_xml($part); $in = false; while (@$r->read()) { $n = $r->localName; if ($r->nodeType === XMLReader::ELEMENT) { if ($n === 'numFmt') { $own[(int) $r->getAttribute('numFmtId')] = (string) $r->getAttribute('formatCode'); } elseif ($n === 'cellXfs') { $in = true; } elseif ($n === 'xf' && $in) { $k = (int) $r->getAttribute('numFmtId'); $plain = strtolower(preg_replace('/"[^"]*"|\\\\.|\[[^\]]*\]/', '', $own[$k] ?? '')); $date[] = ($k >= 14 && $k <= 17) || $k === 22 || ($k >= 27 && $k <= 36) || ($k >= 50 && $k <= 58) || (isset($own[$k]) && preg_match('/[yd]|mmm/', $plain) === 1); } } elseif ($r->nodeType === XMLReader::END_ELEMENT && $n === 'cellXfs') { $in = false; } } }
    $r = sheet_xml($xml); $no = 0; $row = []; $col = -1; $type = 'n'; $style = 0; $v = ''; $whole = false;
    while (@$r->read()) {
        $n = $r->localName; if ($n === 'sheetData' && ($r->nodeType === XMLReader::END_ELEMENT || $r->isEmptyElement)) { $whole = true; break; }
        if ($r->nodeType === XMLReader::ELEMENT) {
            if ($n === 'row') { $no = (int) ($r->getAttribute('r') ?: $no + 1); $row = []; $col = -1; }
            elseif ($n === 'c') { $ref = (string) $r->getAttribute('r'); if (preg_match('/^([A-Z]{1,3})\d+$/', $ref, $m)) { $col = 0; foreach (str_split($m[1]) as $ch) { $col = $col * 26 + ord($ch) - 64; } $col--; } else { $col++; } $type = $r->getAttribute('t') ?? 'n'; $style = (int) $r->getAttribute('s'); $v = ''; }
            elseif (($n === 'v' && $type !== 'inlineStr') || ($n === 't' && $type === 'inlineStr')) { $v .= $r->readString(); }
        } elseif ($r->nodeType === XMLReader::END_ELEMENT) {
            if ($n === 'c' && $col >= 0 && $col < 100 && $v !== '') {
                if ($type === 's') { $v = $shared[(int) $v] ?? ''; } elseif ($type === 'b') { $v = $v === '1' ? 'Yes' : 'No'; } elseif ($type === 'd') { $v = substr($v, 0, 10); } elseif ($type === 'e') { $v = ''; }
                elseif ($type === 'n' && is_numeric($v)) { $days = (int) floor((float) $v); $v = ($date[$style] ?? false) && $days > 0 && $days < 2958466 ? (new DateTimeImmutable($old ? '1904-01-01' : ($days < 60 ? '1899-12-31' : '1899-12-30')))->modify("+$days days")->format('Y-m-d') : sheet_number($v); }
                $row[$col] = trim(mb_substr(mb_scrub($v, 'UTF-8'), 0, 2000));
            } elseif ($n === 'row' && trim(implode('', $row)) !== '') { $full = array_fill(0, max(array_keys($row)) + 1, ''); foreach ($row as $k => $x) { $full[$k] = $x; } $rows[$no] = $full; need(count($rows) <= SHEET_ROWS, 'The file has more than 5,000 rows. Split it.'); }
        }
    }
    need($whole, 'The Excel file is damaged.'); return $rows;
}
/** The uploaded file of a form field, checked, as its rows. */
function uploaded_sheet(string $field): array
{
    $f = $_FILES[$field] ?? null; need(is_array($f) && is_string($f['tmp_name'] ?? null) && ($f['error'] ?? 4) === UPLOAD_ERR_OK && is_uploaded_file($f['tmp_name']), 'Choose an Excel or CSV file.'); need($f['size'] > 0 && $f['size'] <= 2 * 1024 * 1024, 'The file can be at most 2 MB.');
    $rows = read_sheet($f['tmp_name']); need($rows !== [], 'The file is empty.'); return $rows;
}
/** A date as people and banks write it, days first. Returns Y-m-d or null. */
function sheet_date(string $v): ?string
{
    $v = trim(preg_replace('/\s+\d{1,2}:\d{2}.*$/', '', trim($v)));
    foreach (['!Y-m-d', '!d/m/Y', '!j/n/Y', '!d-m-Y', '!d.m.Y', '!d M Y', '!j M Y', '!d-M-Y', '!j-M-Y', '!d-M-y', '!d/m/y', '!M j, Y', '!d F Y'] as $f) { $d = DateTimeImmutable::createFromFormat($f, $v); $x = DateTimeImmutable::getLastErrors(); if ($d !== false && ($x === false || $x['warning_count'] === 0) && $d->format('Y') >= '1900') { return $d->format('Y-m-d'); } }
    return null;
}
/** Heading text without case, brackets and punctuation, to compare with known names. */
function sheet_head(string $h): string { return trim(preg_replace('/[^a-z0-9]+/', ' ', strtolower(preg_replace('/\(.*?\)/', ' ', $h)))); }
/**
 * Finds the heading row and returns [column key => position, rows below it]. $known is [key => accepted headings]; the keys in $must are required.
 */
function sheet_table(array $rows, array $known, array $must): array
{
    foreach (array_slice($rows, 0, 40, true) as $n => $row) {
        $at = []; foreach ($row as $i => $h) { $h = sheet_head($h); foreach ($known as $k => $names) { if (!isset($at[$k]) && in_array($h, $names, true)) { $at[$k] = $i; break; } } }
        if (array_diff($must, array_keys($at)) === []) { return [$at, array_filter($rows, static fn($x) => $x > $n, ARRAY_FILTER_USE_KEY)]; }
    }
    throw new DomainException('The heading row was not found. Download the example file and keep its headings.');
}
/**
 * Sends a workbook to fill in. $columns is [heading => [width, list of choices or null]]; $notes are lines for a second sheet. Cells are text, so numbers keep their first zero.
 */
function send_template(string $file, array $columns, array $notes, array $example = []): never
{
    $x = static fn(string $v): string => htmlspecialchars($v, ENT_XML1 | ENT_QUOTES, 'UTF-8'); $name = static function (int $i): string { $s = ''; for ($i++; $i > 0; $i = intdiv($i - 1, 26)) { $s = chr(65 + ($i - 1) % 26) . $s; } return $s; };
    $row = static function (int $n, array $cells, int $style) use ($x, $name): string { $o = ''; foreach (array_values($cells) as $i => $v) { $o .= '<c r="' . $name($i) . $n . '" s="' . $style . '" t="inlineStr"><is><t xml:space="preserve">' . $x((string) $v) . '</t></is></c>'; } return '<row r="' . $n . '">' . $o . '</row>'; };
    $ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'; $head = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n"; $cols = ''; $lists = ''; $many = 0; $i = 0;
    foreach ($columns as [$wide, $pick]) { $cols .= '<col min="' . ($i + 1) . '" max="' . ($i + 1) . '" width="' . $wide . '" style="1" customWidth="1"/>'; $f = $pick === null ? '' : implode(',', $pick); if ($pick !== null && $pick !== [] && strlen($f) < 250 && !str_contains(implode('', $pick), ',')) { $many++; $lists .= '<dataValidation type="list" allowBlank="1" showErrorMessage="1" sqref="' . $name($i) . '2:' . $name($i) . '5000"><formula1>"' . $x(str_replace('"', '""', $f)) . '"</formula1></dataValidation>'; } $i++; }
    $files = ['[Content_Types].xml' => $head . '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>',
        '_rels/.rels' => $head . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        'xl/workbook.xml' => $head . '<workbook ' . $ns . ' xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Fill in" sheetId="1" r:id="rId1"/><sheet name="Notes" sheetId="2" r:id="rId2"/></sheets></workbook>',
        'xl/_rels/workbook.xml.rels' => $head . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>',
        'xl/styles.xml' => $head . '<styleSheet ' . $ns . '><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF046B94"/></patternFill></fill></fills><borders count="1"><border/></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/><xf numFmtId="49" fontId="1" fillId="2" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1"/></cellXfs></styleSheet>',
        'xl/worksheets/sheet1.xml' => $head . '<worksheet ' . $ns . '><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>' . $cols . '</cols><sheetData>' . $row(1, array_keys($columns), 2) . implode('', array_map(static fn($n, $r) => $row($n + 2, $r, 1), array_keys($example), $example)) . '</sheetData>' . ($many > 0 ? '<dataValidations count="' . $many . '">' . $lists . '</dataValidations>' : '') . '</worksheet>',
        'xl/worksheets/sheet2.xml' => $head . '<worksheet ' . $ns . '><cols><col min="1" max="1" width="110" customWidth="1"/></cols><sheetData>' . implode('', array_map(static fn($n, $v) => $row($n + 1, [$v], 0), array_keys($notes), $notes)) . '</sheetData></worksheet>'];
    send_workbook($file, $files);
}
/** Packs the parts of a workbook and sends it. */
function send_workbook(string $file, array $files): never
{
    $body = $index = ''; $n = 0; foreach ($files as $k => $v) { $meta = pack('vvvvVVVvv', 20, 0, 0, 0, 0x5A21, crc32($v), strlen($v), strlen($v), strlen($k)); $meta = pack('vvvvv', 20, 0, 0, 0, 0x5A21) . pack('VVVvv', crc32($v), strlen($v), strlen($v), strlen($k), 0); $index .= "PK\x01\x02" . pack('v', 20) . $meta . pack('vvvVV', 0, 0, 0, 0, strlen($body)) . $k; $body .= "PK\x03\x04" . $meta . $k . $v; $n++; }
    $out = $body . $index . "PK\x05\x06" . pack('vvvvVVv', 0, 0, $n, $n, strlen($index), strlen($body), 0);
    while (ob_get_level() > 0) { ob_end_clean(); } header('Content-Type: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'); header('Content-Disposition: attachment; filename="' . $file . '.xlsx"'); header('Content-Length: ' . strlen($out)); echo $out; exit;
}
/** The institution's logo and the KUDIX logo for the top of an Excel file: the parts of the workbook, and what the sheet and the list of types need. */
function sheet_logos(): array
{
    $pics = []; $own = KUDIX_PORTAL === 'platform' ? null : ($GLOBALS['kudixAccount']['logo_path'] ?? null);
    foreach ([[$own === null ? '' : KUDIX_PRIVATE_DIR . '/uploads/' . $own, (string) ($GLOBALS['kudixAccount']['tenant_name'] ?? '')], [dirname(__DIR__) . '/assets/images/logo.png', 'KUDIX Micro Banking']] as [$f, $name]) { $s = $f !== '' && is_file($f) ? @getimagesize($f) : false; if ($s !== false && in_array($s[2], [IMAGETYPE_PNG, IMAGETYPE_JPEG], true)) { $k = min(140 / $s[0], 44 / $s[1]); $pics[] = [$f, $s[2] === IMAGETYPE_PNG ? 'png' : 'jpeg', (int) max(1, $s[0] * $k), (int) max(1, $s[1] * $k), $name]; } }
    if ($pics === []) { return [[], '', '']; } $xml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n"; $rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'; $pack = 'http://schemas.openxmlformats.org/package/2006/relationships'; $x = 8; $draw = $links = ''; $files = []; $types = [];
    foreach ($pics as $n => [$f, $type, $w, $h, $name]) {
        $n++; $files["xl/media/image$n.$type"] = (string) file_get_contents($f); $types[$type] = '<Default Extension="' . $type . '" ContentType="image/' . $type . '"/>'; $links .= '<Relationship Id="rId' . $n . '" Type="' . $rel . '/image" Target="../media/image' . $n . '.' . $type . '"/>';
        $draw .= '<xdr:absoluteAnchor><xdr:pos x="' . $x * 9525 . '" y="' . intdiv(64 - $h, 2) * 9525 . '"/><xdr:ext cx="' . $w * 9525 . '" cy="' . $h * 9525 . '"/><xdr:pic><xdr:nvPicPr><xdr:cNvPr id="' . ($n + 1) . '" name="Logo ' . $n . '" descr="' . htmlspecialchars($name, ENT_XML1 | ENT_QUOTES, 'UTF-8') . '"/><xdr:cNvPicPr><a:picLocks noChangeAspect="1"/></xdr:cNvPicPr></xdr:nvPicPr><xdr:blipFill><a:blip r:embed="rId' . $n . '"/><a:stretch><a:fillRect/></a:stretch></xdr:blipFill><xdr:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="' . $w * 9525 . '" cy="' . $h * 9525 . '"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></xdr:spPr></xdr:pic><xdr:clientData/></xdr:absoluteAnchor>'; $x += $w + 24;
    }
    return [['xl/worksheets/_rels/sheet1.xml.rels' => $xml . '<Relationships xmlns="' . $pack . '"><Relationship Id="rId1" Type="' . $rel . '/drawing" Target="../drawings/drawing1.xml"/></Relationships>', 'xl/drawings/drawing1.xml' => $xml . '<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="' . $rel . '">' . $draw . '</xdr:wsDr>', 'xl/drawings/_rels/drawing1.xml.rels' => $xml . '<Relationships xmlns="' . $pack . '">' . $links . '</Relationships>'] + $files,
        '<drawing xmlns:r="' . $rel . '" r:id="rId1"/>', implode('', $types) . '<Override PartName="/xl/drawings/drawing1.xml" ContentType="application/vnd.openxmlformats-officedocument.drawing+xml"/>'];
}
/** Sends rows as an Excel file. Both logos stand above them. Numbers stay numbers, so they can be added up. Every other cell is plain text, never a formula. Long numbers without a point, such as account numbers, stay text. $about are the lines above the heading. A row with '#' => 1 looks like the heading, one with '#' => 2 is bold. $paper holds the widths of the columns: with it the sheet is laid out for printing, on A4 across, one page wide, with lines around the cells and the heading on every page. */
function send_sheet(string $file, array $about, array $head, array $rows, ?array $paper = null): never
{
    $x = static fn(string $v): string => htmlspecialchars((string) preg_replace('/[^\x09\x0A\x0D\x20-\x{D7FF}\x{E000}-\x{FFFD}\x{10000}-\x{10FFFF}]/u', '', $v), ENT_XML1 | ENT_QUOTES, 'UTF-8'); $name = static function (int $i): string { $s = ''; for ($i++; $i > 0; $i = intdiv($i - 1, 26)) { $s = chr(65 + ($i - 1) % 26) . $s; } return $s; };
    $wide = array_map(static fn($h) => mb_strlen((string) $h), array_values($head)); $n = 0; $line = static function (array $cells, int $style) use ($x, $name, &$n, &$wide): string {
        $o = ''; $n++; foreach (array_values($cells) as $i => $v) { $v = (string) $v; if ($style !== 2) { $wide[$i] = min(45, max($wide[$i] ?? 0, mb_strlen($v))); } $number = $style === 0 && preg_match('/^-?(0|[1-9]\d{0,8}|(0|[1-9]\d{0,13})\.\d{1,4})$/', $v) === 1; $o .= '<c r="' . $name($i) . $n . '" s="' . ($number ? (str_contains($v, '.') ? 3 : 0) : ($style === 0 ? 0 : $style)) . '"' . ($number ? '><v>' . $v . '</v>' : ' t="inlineStr"><is><t xml:space="preserve">' . $x($v) . '</t></is>') . '</c>'; } return '<row r="' . $n . '">' . $o . '</row>'; };
    // For paper every cell has lines, long text goes on in the next line, and each row is as high as its longest cell needs.
    $ruled = static function (array $cells, int $style) use ($x, $name, $paper, &$n): string {
        $o = ''; $n++; $high = 1; foreach (array_values($cells) as $i => $v) { $v = (string) $v; $room = max(3, (int) ($paper[$i] ?? 12) - 1); $high = max($high, array_sum(array_map(static fn($p) => max(1, (int) ceil(mb_strlen($p) / $room)), explode("\n", $v)))); $number = $style !== 1 && preg_match('/^-?(0|[1-9]\d{0,8}|(0|[1-9]\d{0,13})\.\d{1,4})$/', $v) === 1; $s = $style === 1 ? 4 : ($number ? (str_contains($v, '.') ? 6 : 7) : 5) + ($style === 2 ? 3 : 0); $o .= '<c r="' . $name($i) . $n . '" s="' . $s . '"' . ($number ? '><v>' . $v . '</v>' : ' t="inlineStr"><is><t xml:space="preserve">' . $x($v) . '</t></is>') . '</c>'; } return '<row r="' . $n . '" ht="' . ($high * 15 + 3) . '" customHeight="1">' . $o . '</row>'; };
    [$extra, $drawing, $types] = sheet_logos(); $body = ''; if ($extra !== []) { $n++; $body = '<row r="1" ht="50" customHeight="1"/>'; } foreach ($about as $a) { $body .= $line([$a], 2); } if ($about !== []) { $n++; } $body .= $paper !== null ? $ruled($head, 1) : $line($head, 1); $top = $n; foreach ($rows as $r) { $style = $r['#'] ?? 0; unset($r['#']); $body .= $paper !== null ? $ruled($r, $style) : $line($r, $style); } if ($paper !== null) { $wide = array_map(static fn($w) => $w - 3, $paper); }
    $cols = ''; foreach ($wide as $i => $w) { $cols .= '<col min="' . ($i + 1) . '" max="' . ($i + 1) . '" width="' . ($w + 3) . '" customWidth="1"/>'; } $ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'; $xml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n"; $rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'; $app = 'application/vnd.openxmlformats-officedocument.spreadsheetml';
    send_workbook($file, ['[Content_Types].xml' => $xml . '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>' . preg_replace('~<Override.*~', '', $types) . '<Override PartName="/xl/workbook.xml" ContentType="' . $app . '.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="' . $app . '.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="' . $app . '.styles+xml"/>' . ($types === '' ? '' : strstr($types, '<Override')) . '</Types>',
        '_rels/.rels' => $xml . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="' . $rel . '/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        'xl/workbook.xml' => $xml . '<workbook ' . $ns . ' xmlns:r="' . $rel . '"><sheets><sheet name="Report" sheetId="1" r:id="rId1"/></sheets>' . ($paper === null ? '' : '<definedNames><definedName name="_xlnm.Print_Titles" localSheetId="0">Report!$' . $top . ':$' . $top . '</definedName></definedNames>') . '</workbook>',
        'xl/_rels/workbook.xml.rels' => $xml . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="' . $rel . '/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="' . $rel . '/styles" Target="styles.xml"/></Relationships>',
        'xl/styles.xml' => $xml . '<styleSheet ' . $ns . '><fonts count="3"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF046B94"/></patternFill></fill></fills><borders count="2"><border/><border>' . implode('', array_map(static fn($b) => '<' . $b . ' style="thin"><color rgb="FF9FB6C3"/></' . $b . '>', ['left', 'right', 'top', 'bottom'])) . '<diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="11"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/><xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/><xf numFmtId="4" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>'
            . '<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>' . implode('', array_map(static fn($f) => '<xf numFmtId="0" fontId="' . $f . '" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf><xf numFmtId="4" fontId="' . $f . '" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyBorder="1" applyAlignment="1"><alignment vertical="center"/></xf><xf numFmtId="0" fontId="' . $f . '" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>', [0, 2])) . '</cellXfs></styleSheet>',
        'xl/worksheets/sheet1.xml' => $xml . '<worksheet ' . $ns . '>' . ($paper === null ? '' : '<sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>') . '<sheetViews><sheetView workbookViewId="0"><pane ySplit="' . $top . '" topLeftCell="A' . ($top + 1) . '" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>' . $cols . '</cols><sheetData>' . $body . '</sheetData>' . ($paper === null ? '' : '<printOptions horizontalCentered="1"/><pageMargins left="0.4" right="0.4" top="0.45" bottom="0.6" header="0.3" footer="0.3"/><pageSetup paperSize="9" orientation="landscape" fitToWidth="1" fitToHeight="0"/><headerFooter><oddFooter>&amp;L' . $x(str_replace('&', '&&', (string) ($about[0] ?? ''))) . '&amp;RPage &amp;P of &amp;N</oddFooter></headerFooter>') . $drawing . '</worksheet>'] + $extra);
}
/** Sends a list as an Excel file, or as a CSV file when it is very long. */
function send_excel(string $file, array $about, array $head, iterable $rows): never
{
    $rows = is_array($rows) ? $rows : iterator_to_array($rows, false); if (count($rows) > 20000) { send_csv($file, $about, $head, $rows); } send_sheet($file . '-' . gmdate('Ymd-His'), $about, $head, $rows);
}
// KUDIX:BLOCK SPREADSHEET END

// KUDIX:BLOCK EXCEL START
// The tables of a page as one Excel file. A page calls excel_page() before it reads its rights; the button stands at the end of the heading above the list.
// The file holds what the page shows this person, so the filters of the page count, and nobody gets more than they may see.

/** Lets this page be downloaded by people with one of the rights in $export. $views are the rights that decide what the page shows: a download never reaches further than the right to download. */
function excel_page(array $export, array $views): void
{
    $a = require_login(); $rank = ['own' => 1, 'branch' => 2, 'tenant' => 3, 'platform' => 4]; $may = array_values(array_filter($export, 'can')); $GLOBALS['kudixExcel'] = $may !== [];
    if ($_SERVER['REQUEST_METHOD'] !== 'POST' || input('do', 12) !== 'excel') { return; }
    csrf_check(); if ($may === []) { require_permission($export[0]); }
    $reach = max(array_map(static fn($p) => $rank[$a['permissions'][$p]] ?? 0, $may));
    foreach ($views as $v) { if (can($v) && ($rank[$a['permissions'][$v]] ?? 0) > $reach) { $GLOBALS['kudixAccount']['permissions'][$v] = (string) array_search($reach, $rank, true); } }
    // From here on the page is only read, as when it is opened.
    $_SERVER['REQUEST_METHOD'] = 'GET'; $_POST = []; define('KUDIX_EXCEL', true); set_time_limit(120); ob_start();
}
/** The button for the heading line above a list. It always stands last in that line. */
function excel_button(): string
{
    return empty($GLOBALS['kudixExcel']) ? '' : '<form method="post" class="k-excel k-noprint">' . csrf_field() . '<input type="hidden" name="do" value="excel"><button class="k-xls" title="Download this list for Excel"><i class="fa-solid fa-file-excel" aria-hidden="true"></i><span>Excel</span></button></form>';
}
/** The words of a cell: its first line, and what stands in smaller letters below it. An amount is given as a plain number, except in a heading. */
function excel_cell(DOMNode $cell, bool $head = false): array
{
    $say = static function (DOMNode $n) use (&$say): string {
        if ($n instanceof DOMText) { return (string) preg_replace('/\s+/u', ' ', $n->data); } if (!$n instanceof DOMElement) { return ''; }
        $class = ' ' . $n->getAttribute('class') . ' '; if (in_array($n->tagName, ['i', 'svg', 'button', 'script', 'select', 'img', 'details'], true) || $n->hasAttribute('hidden') || preg_match('~ (visually-hidden|k-noprint|k-avatar|k-face|btn) ~', $class) === 1) { return ''; }
        if ($n->tagName === 'input') { return in_array($n->getAttribute('type'), ['text', 'number', ''], true) ? $n->getAttribute('value') : ''; } if ($n->tagName === 'br') { return "\n"; }
        $t = ''; foreach ($n->childNodes as $x) { $t .= $say($x); } return in_array($n->tagName, ['div', 'p', 'small', 'li', 'form'], true) ? "\n$t\n" : $t;
    };
    $l = array_values(array_filter(array_map('trim', explode("\n", $say($cell))), static fn($x) => $x !== '')); if ($head) { return [implode(' ', $l), '']; }
    $plain = static fn(string $t): string => preg_match('/^(?:[A-Z]{3} )?(-?)(?:[A-Z]{3} )?(\d{1,3}(?:,\d{3})+|\d+)(\.\d{1,4})?$/', $t, $m) === 1 ? $m[1] . str_replace(',', '', $m[2]) . ($m[3] ?? '') : $t; return [$plain($l[0] ?? ''), $plain(implode(', ', array_slice($l, 1)))];
}
/** Called at the end of the page. Does nothing unless the page was asked for as a file. */
function excel_send(): void
{
    if (!defined('KUDIX_EXCEL')) { return; } $html = ''; while (ob_get_level() > 0) { $html = ob_get_clean() . $html; }
    $d = new DOMDocument(); @$d->loadHTML('<?xml encoding="UTF-8">' . $html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_COMPACT | LIBXML_PARSEHUGE); $x = new DOMXPath($d); $in = '//main[@id="content"]'; $rows = []; $first = null; $count = 0;
    foreach ($x->query($in . '//table[not(ancestor-or-self::*[@hidden or contains(concat(" ", @class, " "), " modal ") or contains(concat(" ", @class, " "), " k-noprint ")])]') as $table) {
        $lines = []; foreach ($x->query('.//tr', $table) as $tr) { $r = []; foreach ($tr->childNodes as $c) { if (!$c instanceof DOMElement || !in_array($c->tagName, ['td', 'th'], true)) { continue; } $r[] = excel_cell($c, $tr->parentNode->nodeName === 'thead'); for ($n = (int) $c->getAttribute('colspan'); $n > 1; $n--) { $r[] = ['', '']; } } $lines[] = [$r, $tr->parentNode->nodeName]; }
        $body = array_filter($lines, static fn($l) => $l[1] !== 'thead'); if ($body === []) { continue; } $wide = max(array_map(static fn($l) => count($l[0]), $lines)); $keep = [];
        // A column with nothing in it, or with the same link in every row and no heading, is left out. What stands below the first line of a cell gets a column of its own.
        $titles = array_values(array_filter($lines, static fn($l) => $l[1] === 'thead'))[0][0] ?? null;
        for ($n = 0; $n < $wide; $n++) { foreach ([0, 1] as $k) { $has = array_unique(array_filter(array_map(static fn($l) => $l[0][$n][$k] ?? '', $body), static fn($v) => $v !== '')); if (count($has) > ($k === 0 && $titles !== null && ($titles[$n][0] ?? '') === '' ? 1 : 0)) { $keep[] = [$n, $k]; } } }
        $name = $x->evaluate('string((preceding::*[self::h2 or self::h3 or self::summary][ancestor::main])[last()])', $table); $name = trim((string) preg_replace('/\s+/u', ' ', $name)); $head = null;
        foreach ($lines as $l) { $r = array_map(static fn($c) => $l[1] === 'thead' && $c[1] === 1 ? $l[0][$c[0]][0] . ', details' : ($l[0][$c[0]][$c[1]] ?? ''), $keep); if ($l[1] === 'thead') { $head = $r; continue; } if ($first === null) { $first = $head ?? $r; if ($name !== '') { $GLOBALS['kudixExcelName'] = $name; } if ($head === null) { continue; } $head = null; } elseif ($head !== null) { array_push($rows, [''], ['#' => 2, $name], ['#' => 1, ...$head]); $head = null; } $rows[] = $r + ($l[1] === 'tfoot' ? ['#' => 2] : []); $count++; }
    }
    $me = $GLOBALS['kudixAccount']; $code = basename((string) $_SERVER['SCRIPT_NAME'], '.php'); $used = array_filter($_GET, static fn($v, $k) => is_string($v) && $v !== '' && $k !== 'page', ARRAY_FILTER_USE_BOTH); $title = excel_cell($x->query("$in//h1")->item(0) ?? $d->createTextNode($code), true)[0]; $lead = trim($x->evaluate("string($in//*[contains(concat(' ', @class, ' '), ' k-lead ')])"));
    if (KUDIX_IS_TENANT) { q('INSERT INTO export_logs (tenant_id, user_id, report_code, format, filters, row_count, ip_address) VALUES (?,?,?,?,?,?,?)', [$me['tenant_id'], $me['id'], $code, 'xlsx', json_encode($used, JSON_INVALID_UTF8_SUBSTITUTE), $count, client_ip()]); }
    audit('page.exported', 'success', ['target_type' => 'page', 'target_id' => $code, 'after' => ['filters' => $used, 'rows' => $count]]); $all = (int) ($GLOBALS['kudixExcelAll'] ?? 0);
    send_excel(str_replace('_', '-', $code), array_values(array_filter([KUDIX_IS_TENANT ? (string) $me['tenant_name'] : 'KUDIX platform', $title, $lead, 'Made ' . local_time(gmdate('Y-m-d H:i:s')) . ' by ' . $me['full_name'], $all > 5000 ? 'Only the first 5,000 of ' . number_format($all) . ' rows. Choose fewer with the filters of the page.' : '', (string) ($GLOBALS['kudixExcelName'] ?? '')], static fn($v) => $v !== '')), $first ?? ['Nothing to show'], $rows);
}
// KUDIX:BLOCK EXCEL END

excel_page(['reports_cash.export'], ['cash.view', 'tellers.view', 'teller_sessions.view']);
$me = require_login(); $t = (int) $me['tenant_id']; $views = array_filter(['cash.view', 'tellers.view', 'teller_sessions.view'], 'can'); if ($views === []) { require_permission('cash.view'); }
$set = one('SELECT * FROM tenant_settings WHERE tenant_id = ?', [$t]); $cur = $set['currency'];
/** Reach of a permission as a condition. Someone limited to their own records sees only their own till. */
/** Staff who may look after a vault: whoever moves or approves cash in its branch. */
function vault_people(int $t, int $branch): array { static $r = []; return $r[$branch] ??= (static function () use ($t, $branch): array { $ids = array_unique([...holders($t, ['cash.transfer'], $branch), ...holders($t, ['cash.approve'], $branch)]); return $ids === [] ? [] : array_column(q('SELECT id, full_name FROM users WHERE tenant_id = ? AND id IN (' . implode(',', array_fill(0, count($ids), '?')) . ') ORDER BY full_name', [$t, ...array_values($ids)])->fetchAll(), 'full_name', 'id'); })(); }
$within = static function (string $perm, string $column, string $user) use ($me): array { $s = $me['permissions'][$perm] ?? null; return $s === null ? ['1 = 0', []] : ($s === 'own' ? ["$user = ?", [$me['id']]] : branch_filter($s, $column)); };
$at = static function (string $perm, int $branch) use ($me): bool { $s = $me['permissions'][$perm] ?? null; return $s === 'tenant' || ($s === 'branch' && in_array($branch, my_branches(), true)); };
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check(); $do = input('do', 20); $perm = ['vault' => 'tellers.create', 'till' => 'tellers.create', 'limits' => 'tellers.edit', 'vault_edit' => 'tellers.edit', 'vault_in' => 'cash.transfer', 'settle' => 'teller_sessions.approve', 'recount' => 'teller_sessions.approve', 'open_till' => 'teller_sessions.approve', 'open_tills' => 'teller_sessions.approve'][$do] ?? null;
    if ($perm === null) { kudix_stop(400, 'Nothing was changed', 'Open the page again and choose an action.'); } require_permission($perm); require_writable_tenant('savings'); $said = 'Saved.';
    try {
        $ok = attempt(function () use ($do, $perm, $at, $t, $me, &$said): void {
            $day = business_day($t); $cur = $day['currency']; $dec = (int) $day['currency_decimals']; $row = (int) input('row', 20); $deny = 'You cannot do this for that branch.';
            $sum = static function (string $k, string $what, bool $must = true) use ($dec): ?string { $x = input($k, 20); if ($x === '' && !$must) { return null; } $x = parse_money($x, $dec); need($x !== null && bccomp($x, '0', 4) > 0, "$what: enter an amount greater than zero."); return $x; };
            // With the three roles a till may pay out nothing at all, as the tills of the General Manager and the accountant.
            $out = static fn(): string => gf_only() && in_array(rtrim(rtrim(input('withdrawal_limit', 20), '0'), '.'), ['', '0'], true) ? '0' : $sum('withdrawal_limit', gf_only() ? 'Pays out up to' : 'Withdrawal limit');
            if ($do === 'open_till' || $do === 'open_tills') {
                need(gf_only(), 'Each officer opens their own till under My till.'); $list = $do === 'open_till' ? [$row => input('seen', 25)] : []; if ($do === 'open_tills') { foreach (explode(',', input('seen', 5000)) as $x) { $x = explode(':', $x); if (ctype_digit($x[0]) && isset($x[1])) { $list[(int) $x[0]] = $x[1]; } } } need($list !== [], 'Every till is already open.');
                ksort($list); foreach ($list as $k => $seen) { open_till($t, $day, $k, $seen); } $said = count($list) === 1 ? 'The till is open. The officer was told and can take money now.' : count($list) . ' tills are open. The officers were told and can take money now.';
            } elseif ($do === 'vault') {
                $b = need_open_branch($t, (int) input('branch', 20)); need($at($perm, (int) $b['id']), $deny); $name = input('name', 150) ?: $b['name'] . ' vault'; $max = $sum('max_balance', 'Most it may hold', false); $code = tenant_number($t, 'vault', 'V', 4);
                q("INSERT INTO cash_accounts (tenant_id, branch_id, code, name, cash_type, gl_account_id, currency, max_balance) VALUES (?,?,?,?, 'vault', ?,?,?)", [$t, $b['id'], $code, $name, gl_account($t, 'cash.vault', $day['business_date'], (int) $b['id']), $cur, $max]); audit('vault.created', 'success', ['branch_id' => $b['id'], 'target_type' => 'cash_account', 'target_id' => $GLOBALS['db']->lastInsertId(), 'after' => ['name' => $name, 'max_balance' => $max]]);
            } elseif ($do === 'till') {
                $b = need_open_branch($t, (int) input('branch', 20)); need($at($perm, (int) $b['id']), $deny); $u = (int) input('user', 20); $who = one("SELECT u.* FROM users u JOIN user_branches x ON x.tenant_id = u.tenant_id AND x.user_id = u.id AND x.branch_id = ? WHERE u.tenant_id = ? AND u.id = ? AND u.status = 'active'", [$b['id'], $t, $u]); need($who !== null, 'Choose an active staff member who works in that branch.'); need($u !== (int) $me['id'] || $day['allow_self_approval'], 'Someone else must set up your till.');
                $v = [gf_only() ? '0' : $sum('deposit_limit', 'Deposit limit'), $out()]; $max = $sum('max_balance', 'Most the till may hold', false); $code = tenant_number($t, 'till', 'T', 4); $name = 'Till ' . ltrim(substr($code, 1), '0') . ', ' . $who['full_name'];
                q("INSERT INTO cash_accounts (tenant_id, branch_id, code, name, cash_type, gl_account_id, custodian_user_id, currency, max_balance) VALUES (?,?,?,?, 'till', ?,?,?,?)", [$t, $b['id'], $code, mb_substr($name, 0, 150), gl_account($t, 'cash.till', $day['business_date'], (int) $b['id']), $u, $cur, $max]); $cash = (int) $GLOBALS['db']->lastInsertId();
                q('INSERT INTO tellers (tenant_id, branch_id, user_id, cash_account_id, teller_code, deposit_limit, withdrawal_limit) VALUES (?,?,?,?,?,?,?)', [$t, $b['id'], $u, $cash, $code, ...$v]); audit('teller.created', 'success', ['branch_id' => $b['id'], 'target_type' => 'teller', 'target_id' => $GLOBALS['db']->lastInsertId(), 'after' => ['staff' => $who['full_name'], 'deposit_limit' => $v[0], 'withdrawal_limit' => $v[1], 'max_balance' => $max]]);
            } elseif ($do === 'limits') {
                $l = one('SELECT l.*, c.max_balance, c.balance FROM tellers l JOIN cash_accounts c ON c.tenant_id = l.tenant_id AND c.id = l.cash_account_id WHERE l.tenant_id = ? AND l.id = ?', [$t, $row]); need($l !== null && $at($perm, (int) $l['branch_id']), $deny); need((int) $l['user_id'] !== (int) $me['id'] || $day['allow_self_approval'], 'Someone else must change your limits.'); lock_cash($t, (int) $l['cash_account_id']);
                $new = [gf_only() ? $l['deposit_limit'] : $sum('deposit_limit', 'Deposit limit'), $out()]; $max = $sum('max_balance', 'Most the till may hold', false); $status = input('status', 10) === 'suspended' ? 'suspended' : 'active'; need($status === 'active' || one("SELECT id FROM teller_sessions WHERE tenant_id = ? AND teller_id = ? AND status <> 'closed'", [$t, $row]) === null, 'Close the till before you suspend it.');
                q('UPDATE tellers SET deposit_limit = ?, withdrawal_limit = ?, status = ? WHERE tenant_id = ? AND id = ?', [...$new, $status, $t, $row]); q('UPDATE cash_accounts SET max_balance = ? WHERE tenant_id = ? AND id = ?', [$max, $t, $l['cash_account_id']]);
                audit('teller.limits_changed', 'success', ['branch_id' => $l['branch_id'], 'target_type' => 'teller', 'target_id' => $row, 'before' => ['deposit_limit' => $l['deposit_limit'], 'withdrawal_limit' => $l['withdrawal_limit'], 'max_balance' => $l['max_balance'], 'status' => $l['status']], 'after' => ['deposit_limit' => $new[0], 'withdrawal_limit' => $new[1], 'max_balance' => $max, 'status' => $status]]);
            } elseif ($do === 'vault_edit') {
                $v = one("SELECT * FROM cash_accounts WHERE tenant_id = ? AND id = ? AND cash_type = 'vault'", [$t, $row]); need($v !== null && $at($perm, (int) $v['branch_id']), $deny); $v = one('SELECT * FROM cash_accounts WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $row]); $name = input('name', 150); need($name !== '', 'Enter the name of the vault.'); $max = $sum('max_balance', 'Most it may hold', false); $on = input('status', 10) === 'off' ? 0 : 1; $can = vault_people($t, (int) $v['branch_id']); $who = [];
                foreach (['officer', 'deputy'] as $k) { $u = (int) input($k, 20); need($u === 0 || isset($can[$u]), 'Choose an officer from the list.'); $who[] = $u ?: null; } need($who[0] === null || $who[0] !== $who[1], 'Choose two different officers.');
                if (!$on) { need(bccomp($v['balance'], '0', 4) === 0, $v['name'] . ' still holds ' . money($v['balance'], $cur) . '. Move it out first.'); need(one("SELECT id FROM cash_transfers WHERE tenant_id = ? AND ? IN (from_cash_account_id, to_cash_account_id) AND status IN ('pending_approval','approved','dispatched') LIMIT 1", [$t, $row]) === null, 'A cash transfer of this vault is not finished yet.'); }
                q('UPDATE cash_accounts SET name = ?, max_balance = ?, is_active = ?, custodian_user_id = ?, deputy_user_id = ? WHERE tenant_id = ? AND id = ?', [$name, $max, $on, ...$who, $t, $row]); audit('vault.changed', 'success', ['branch_id' => $v['branch_id'], 'target_type' => 'cash_account', 'target_id' => $row, 'before' => ['name' => $v['name'], 'max_balance' => $v['max_balance'], 'in_use' => (int) $v['is_active'], 'officer' => $v['custodian_user_id'], 'deputy' => $v['deputy_user_id']], 'after' => ['name' => $name, 'max_balance' => $max, 'in_use' => $on, 'officer' => $who[0], 'deputy' => $who[1]]]);
            } elseif ($do === 'vault_in') {
                $n = $sum('amount', 'Amount'); $v = one("SELECT * FROM cash_accounts WHERE tenant_id = ? AND id = ? AND cash_type = 'vault' AND is_active = 1", [$t, (int) input('vault', 20)]); need($v !== null && $at($perm, (int) $v['branch_id']), $deny); $why = input('reason', 200); need($why !== '', 'Say where this cash was counted.');
                request_approval($t, (int) $v['branch_id'], 'cash.vault_in', 'cash_account', (int) $v['id'], $n, money($n, $cur) . ' into ' . $v['name'] . ' as opening cash', ['vault' => (int) $v['id'], 'kind' => 'opening', 'reason' => $why]); $said = 'Sent for approval. The vault balance changes when it is approved.';
            } else {
                $s = one('SELECT s.*, l.user_id, l.cash_account_id FROM teller_sessions s JOIN tellers l ON l.tenant_id = s.tenant_id AND l.id = s.teller_id WHERE s.tenant_id = ? AND s.id = ?', [$t, $row]); need($s !== null && $at($perm, (int) $s['branch_id']), $deny); $cash = lock_cash($t, (int) $s['cash_account_id']); $s = one("SELECT * FROM teller_sessions WHERE tenant_id = ? AND id = ? AND status = 'pending_close' FOR UPDATE", [$t, $row]) ?? throw new DomainException('This till is no longer waiting for review.'); $why = input('reason', 500); need($why !== '', 'Write what you found.');
                need(!in_array((int) $me['id'], [(int) $cash['custodian_user_id'], (int) $s['closed_by']], true), 'Someone else must review your till.'); $log = static fn(string $what) => audit("till.$what", 'success', ['branch_id' => $s['branch_id'], 'target_type' => 'teller_session', 'target_id' => $row, 'reason' => $why, 'after' => ['difference' => $s['difference']]]);
                if ($do === 'recount') { q("UPDATE teller_sessions SET status = 'open', expected_closing = NULL, counted_closing = NULL, difference = NULL, closed_by = NULL WHERE tenant_id = ? AND id = ?", [$t, $row]); $log('sent_back'); $said = 'Sent back to the teller to count again.'; return; }
                $short = bccomp($s['difference'], '0', 4) < 0; need(!$short || !gf_only() || can('cash.approve'), 'Only the General Manager accepts missing cash.'); $n = ltrim($s['difference'], '-'); $b = (int) $cash['branch_id']; $kind = $short ? 'shortage' : 'overage'; $gl = gl_account($t, "cash.$kind", $s['business_date'], $b);
                $j = post_journal($t, ['branch' => $b, 'date' => $s['business_date'], 'currency' => $cur, 'source' => 'cash', 'reference' => $s['session_number'], 'description' => ucfirst($kind) . ' in ' . $cash['name']], [[$b, (int) $cash['gl_account_id'], $s['difference'], null, 'cash_account', (int) $cash['id']], [$b, $gl, $short ? $n : '-' . $n, null, 'teller_session', $row]]);
                q('INSERT INTO teller_exceptions (tenant_id, teller_session_id, exception_type, amount, explanation, authorised_by, journal_entry_id) VALUES (?,?,?,?,?,?,?)', [$t, $row, $kind, $n, $why, $me['id'], $j]); move_cash($t, $cash, $s, $short ? 'out' : 'in', $n, ['journal' => $j, 'date' => $s['business_date'], 'type' => $kind, 'source' => 'teller_session', 'reference' => $s['session_number'], 'notes' => mb_substr($why, 0, 500), 'maker' => (int) $s['closed_by'], 'approver' => (int) $me['id']]);
                q("UPDATE teller_sessions SET status = 'closed', closed_at = UTC_TIMESTAMP(), approved_by = ? WHERE tenant_id = ? AND id = ?", [$me['id'], $t, $row]); book_case($t, $day, $cash, $kind, $n, $row, $j, $why); $log($kind . '_accepted'); $said = 'Till closed. The ' . $kind . ' of ' . money($n, $cur) . ' was recorded. It is now looked into under Cash differences.';
            }
        });
    } catch (PDOException $x) { if (!is_duplicate($x)) { throw $x; } $ok = false; flash('danger', 'That staff member already has a till.'); }
    if ($ok) { flash('success', $said); } redirect(input('back', 10) === 'dashboard' ? 'dashboard.php#tills' : 'cash.php');
}
$live = $me['tenant_status'] !== 'read_only' && in_array('savings', $me['modules'], true); $may = static fn(string $p) => $live && can($p) && $me['permissions'][$p] !== 'own';
[$w, $p] = $within(can('cash.view') ? 'cash.view' : 'tellers.view', 'c.branch_id', 'c.custodian_user_id'); $cash = q("SELECT c.*, b.name AS branch, u.full_name AS officer, d.full_name AS deputy, l.id AS teller_id, l.deposit_limit, l.withdrawal_limit, l.status AS teller_status, (SELECT s.status FROM teller_sessions s WHERE s.tenant_id = c.tenant_id AND s.teller_id = l.id AND s.status <> 'closed') AS session FROM cash_accounts c JOIN branches b ON b.tenant_id = c.tenant_id AND b.id = c.branch_id LEFT JOIN tellers l ON l.tenant_id = c.tenant_id AND l.cash_account_id = c.id LEFT JOIN users u ON u.tenant_id = c.tenant_id AND u.id = c.custodian_user_id LEFT JOIN users d ON d.tenant_id = c.tenant_id AND d.id = c.deputy_user_id WHERE c.tenant_id = ? AND c.cash_type IN ('vault','till') AND $w ORDER BY b.is_head_office DESC, b.name, c.cash_type = 'till', c.name", [$t, ...$p])->fetchAll();
[$w, $p] = $within('teller_sessions.view', 's.branch_id', 'l.user_id'); $review = q("SELECT s.*, c.name AS till, b.name AS branch, l.user_id FROM teller_sessions s JOIN tellers l ON l.tenant_id = s.tenant_id AND l.id = s.teller_id JOIN cash_accounts c ON c.tenant_id = l.tenant_id AND c.id = l.cash_account_id JOIN branches b ON b.tenant_id = s.tenant_id AND b.id = s.branch_id WHERE s.tenant_id = ? AND s.status = 'pending_close' AND $w ORDER BY s.id", [$t, ...$p])->fetchAll();
$sessions = q("SELECT s.*, c.name AS till, b.name AS branch, x.exception_type, x.explanation, u.full_name AS reviewer FROM teller_sessions s JOIN tellers l ON l.tenant_id = s.tenant_id AND l.id = s.teller_id JOIN cash_accounts c ON c.tenant_id = l.tenant_id AND c.id = l.cash_account_id JOIN branches b ON b.tenant_id = s.tenant_id AND b.id = s.branch_id LEFT JOIN teller_exceptions x ON x.tenant_id = s.tenant_id AND x.teller_session_id = s.id LEFT JOIN users u ON u.tenant_id = x.tenant_id AND u.id = x.authorised_by WHERE s.tenant_id = ? AND $w ORDER BY s.id DESC LIMIT 10", [$t, ...$p])->fetchAll();
$vaults = []; foreach ($cash as $c) { if ($c['cash_type'] === 'vault' && $c['is_active'] && $at('cash.transfer', (int) $c['branch_id'])) { $vaults[$c['id']] = $c['name'] . ', ' . money($c['balance'], $cur); } }
$open = static function (string $scope) use ($t): array { [$w, $p] = branch_filter($scope, "id"); return array_column(q("SELECT id, name FROM branches WHERE tenant_id = ? AND status = 'active' AND $w ORDER BY is_head_office DESC, name", [$t, ...$p])->fetchAll(), "name", "id"); };
$branches = $may("tellers.create") ? $open($me['permissions']['tellers.create']) : []; $staff = [];
if ($branches !== []) { foreach (q("SELECT u.id, u.full_name, b.name AS branch, b.id AS bid FROM users u JOIN user_branches x ON x.tenant_id = u.tenant_id AND x.user_id = u.id JOIN branches b ON b.tenant_id = x.tenant_id AND b.id = x.branch_id WHERE u.tenant_id = ? AND u.status = 'active' AND NOT EXISTS (SELECT 1 FROM tellers l WHERE l.tenant_id = u.tenant_id AND l.user_id = u.id) ORDER BY u.full_name", [$t]) as $u) { if (isset($branches[$u['bid']])) { $staff[$u['id']] = $u['full_name']; } } }
$limits = static fn(array $c, string $x) => '<div class="k-grid">' . (gf_only() ? '' : field('deposit_limit', "Deposits up to ($cur)", isset($c['deposit_limit']) ? money($c['deposit_limit']) : '', 'text', ['required' => true, 'inputmode' => 'decimal', 'maxlength' => 20, 'suffix' => $x])) . field('withdrawal_limit', gf_only() ? "Pays out up to ($cur)" : "Withdrawals up to ($cur)", isset($c['withdrawal_limit']) ? money($c['withdrawal_limit']) : '', 'text', ['required' => !gf_only(), 'inputmode' => 'decimal', 'maxlength' => 20, 'suffix' => $x]) . field('max_balance', "Most the till may hold ($cur, optional)", isset($c['max_balance']) ? money($c['max_balance']) : '', 'text', ['inputmode' => 'decimal', 'maxlength' => 20, 'suffix' => $x]) . '</div>';
page_start(gf_only() ? 'Tills' : 'Tills and vaults', 'Business date ' . show_date($set['business_date']) . '.'); if (gf_only()) { tills_panel($t, $cur, $set['business_date'], $set['timezone']); }
?>
<?php foreach ($review as $s): ?><section class="k-panel k-panel-note"><h2><?= e($s['till']) ?>: <?= bccomp($s['difference'], '0', 4) < 0 ? 'cash is short' : 'too much cash' ?></h2><dl class="k-facts mb-3"><dt>Branch and date</dt><dd><?= e($s['branch'] . ', ' . show_date($s['business_date'])) ?></dd><dt>Records show</dt><dd><?= e(money($s['expected_closing'], $cur)) ?></dd><dt>Officer counted</dt><dd><?= e(money($s['counted_closing'], $cur)) ?></dd><dt>Difference</dt><dd><strong><?= e(money($s['difference'], $cur)) ?></strong></dd></dl>
<?php if ($live && $at('teller_sessions.approve', (int) $s['branch_id']) && (int) $s['user_id'] !== (int) $me['id']): ?><form method="post"><?= csrf_field() ?><input type="hidden" name="row" value="<?= $s['id'] ?>"><?= field('reason', 'What you found', '', 'text', ['required' => true, 'maxlength' => 500, 'suffix' => $s['id']]) ?><div class="k-actions"><?php if (bccomp($s['difference'], '0', 4) >= 0 || !gf_only() || can('cash.approve')): ?><button class="btn btn-primary" name="do" value="settle">Accept difference and close till</button><?php else: ?><span class="k-quiet">Only the General Manager accepts missing cash.</span><?php endif; ?><button class="btn btn-outline-secondary" name="do" value="recount">Send back to count again</button></div></form><?php else: ?><p class="mb-0">A supervisor must review this.</p><?php endif; ?></section><?php endforeach; ?>
<?php if (can('cash.view') || can('tellers.view')): ?><section class="k-panel" data-find="Find a till, vault or branch"><div class="k-panel-head"><h2>Tills and vaults</h2><div class="k-actions"><?php if (sees_vaults()): ?><a class="btn btn-sm btn-outline-primary" href="vault.php">Move cash</a><?php endif; ?><?= excel_button() ?></div></div><?php if ($cash === []): ?><p class="k-empty">None yet. Each branch needs a vault, and each officer needs a till.</p><?php else: ?><div class="table-responsive" data-live="cash"><table class="table"><thead><tr><th>Name</th><th>Branch</th><th>Status</th><?php if (!gf_only()): ?><th class="k-num">Deposit limit</th><?php endif; ?><th class="k-num"><?= gf_only() ? 'Pays out up to' : 'Withdrawal limit' ?></th><th class="k-num">Holds (<?= e($cur) ?>)</th></tr></thead><tbody><?php foreach ($cash as $c): $till = $c['cash_type'] === 'till'; ?><tr><td><?= e($c['name']) ?><?php if ($till && $may('tellers.edit') && $at('tellers.edit', (int) $c['branch_id'])): ?><details><summary>Change limits</summary><?= post_form('limits', '<input type="hidden" name="row" value="' . $c['teller_id'] . '">' . $limits($c, (string) $c['id']) . choice('status', 'Status', ['active' => 'Active', 'suspended' => 'Suspended'], $c['teller_status'], ['suffix' => $c['id']]), 'Save till') ?></details><?php elseif (!$till): ?><?php if ($c['officer'] !== null || $c['deputy'] !== null): ?><br><small>Looked after by <?= e(implode(' and ', array_filter([$c['officer'], $c['deputy']]))) ?></small><?php endif; ?><?php if ($may('tellers.edit') && $at('tellers.edit', (int) $c['branch_id'])): $people = ['0' => 'Nobody named'] + vault_people($t, (int) $c['branch_id']); ?><details><summary>Change vault</summary><?= post_form('vault_edit', '<input type="hidden" name="row" value="' . $c['id'] . '"><div class="k-grid">' . field('name', 'Name', $c['name'], 'text', ['required' => true, 'maxlength' => 150, 'suffix' => 'v' . $c['id']]) . field('max_balance', "Most it may hold ($cur, optional)", $c['max_balance'] === null ? '' : money($c['max_balance']), 'text', ['inputmode' => 'decimal', 'maxlength' => 20, 'suffix' => 'v' . $c['id']]) . choice('officer', 'Officer', $people, $c['custodian_user_id'], ['suffix' => 'v' . $c['id']]) . choice('deputy', 'Second officer', $people, $c['deputy_user_id'], ['suffix' => 'v' . $c['id']]) . choice('status', 'Status', ['on' => 'In use', 'off' => 'Not in use'], $c['is_active'] ? 'on' : 'off', ['suffix' => 'v' . $c['id']]) . '</div>', 'Save vault') ?></details><?php endif; ?><?php endif; ?></td><td><?= e($c['branch']) ?></td><td><?= $till ? (($c['teller_status'] ?? 'active') !== 'active' ? badge($c['teller_status']) : ($c['session'] === null ? 'Closed' : badge($c['session']))) : ($c['is_active'] ? 'Vault' : badge('off')) ?></td><?php if (!gf_only()): ?><td class="k-num"><?= $till ? e(money($c['deposit_limit'])) : '-' ?></td><?php endif; ?><td class="k-num"><?= $till ? e(money($c['withdrawal_limit'])) : '-' ?></td><td class="k-num"><?= e(money($c['balance'])) ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?>
<?php if ($branches !== []): ?><details class="mt-3"><summary>Add a till</summary><?php if ($staff === []): ?><p>Everyone in your branches already has a till.</p><?php else: ?><?= post_form('till', '<div class="k-grid">' . choice('user', 'Staff member', $staff) . choice('branch', 'Branch', $branches, '', ['suffix' => 'till']) . '</div>' . $limits([], 'new'), 'Add till') ?><?php endif; ?></details><details class="mt-3"><summary>Add a vault</summary><?= post_form('vault', '<div class="k-grid">' . choice('branch', 'Branch', $branches, '', ['suffix' => 'vault']) . field('name', 'Name (optional)', '', 'text', ['maxlength' => 150], 'Otherwise the branch name is used') . field('max_balance', "Most it may hold ($cur, optional)", '', 'text', ['inputmode' => 'decimal', 'maxlength' => 20, 'suffix' => 'vault']) . '</div>', 'Add vault') ?></details><?php endif; ?></section><?php endif; ?>
<?php if ($may('cash.transfer') && $vaults !== []): ?><section class="k-panel"><details><summary>Enter cash we already held when we started using KUDIX</summary><div class="mt-3"><?= post_form('vault_in', '<div class="k-grid">' . choice('vault', 'Vault', $vaults, '', ['suffix' => 'in']) . field('amount', "Amount in $cur", '', 'text', ['required' => true, 'inputmode' => 'decimal', 'maxlength' => 20, 'suffix' => 'in']) . field('reason', 'Counted when and by whom', '', 'text', ['required' => true, 'maxlength' => 200, 'suffix' => 'in']) . '</div>', 'Send for approval') ?></div></details></section><?php endif; ?>
<?php if (can('teller_sessions.view')): ?><section class="k-panel mt-4" data-live="days"><details><summary>Recent till days</summary><?php if ($sessions === []): ?><p class="k-empty">No till has been opened yet.</p><?php else: ?><div class="table-responsive"><table class="table"><thead><tr><th>Date</th><th>Till</th><th>Status</th><th class="k-num">Opening</th><th class="k-num">In</th><th class="k-num">Out</th><th class="k-num">Counted</th><th class="k-num">Difference</th></tr></thead><tbody><?php foreach ($sessions as $r): ?><tr><td><?= e(show_date($r['business_date'])) ?></td><td><?= e($r['till']) ?><br><small><?= e($r['branch']) ?></small></td><td><?= badge($r['status']) ?></td><td class="k-num"><?= e(money($r['opening_balance'])) ?></td><td class="k-num"><?= e(money($r['total_in'])) ?></td><td class="k-num"><?= e(money($r['total_out'])) ?></td><td class="k-num"><?= $r['counted_closing'] === null ? '-' : e(money($r['counted_closing'])) ?></td><td class="k-num"><?= $r['difference'] === null ? '-' : e(money($r['difference'])) ?><?= $r['explanation'] !== null ? '<br><small>' . e($r['reviewer'] . ': ' . $r['explanation']) . '</small>' : '' ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></details></section><?php endif; ?>
<?php
page_end();

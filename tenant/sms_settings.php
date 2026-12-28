<?php
declare(strict_types=1);
/**
 * KUDIX MICRO BANKING: tenant/sms_settings.php
 * SMS in one place: API key, address and sender ID, which messages go out, and what is still waiting.
 * The key is encrypted and never shown again. The full technical form stays under Connections.
 * Permission: integrations.view; .edit to change, .test for the test SMS, messages.edit for the choice of messages, messages.send to send what is waiting
 */
const KUDIX_PORTAL = 'tenant';

// KUDIX:BLOCK CORE START
// Configuration, errors, security headers, PDO connection, session, CSRF and audit.

const KUDIX_IS_TENANT = KUDIX_PORTAL === 'tenant';
const KUDIX_IS_CUSTOMER = KUDIX_PORTAL === 'customer';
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
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . e($title) . ' | KUDIX</title><link rel="icon" type="image/png" href="../assets/images/icon-48.png"><link rel="stylesheet" href="../assets/vendor/bootstrap/bootstrap.min.css"><link rel="stylesheet" href="../assets/css/kudix.css?v=' . (int) @filemtime(dirname(__DIR__) . '/assets/css/kudix.css') . '"></head><body class="k-stop"><main><span class="k-plate is-kudix"><span class="k-logo"><img src="../assets/images/logo.png" width="880" height="323" alt="KUDIX Micro Banking"></span></span><h1>' . e($title) . '</h1><p>' . e($message) . '</p><p class="k-ref">Reference ' . KUDIX_REQUEST_ID . '</p><a class="btn btn-primary" href="dashboard.php">Go to dashboard</a></main></body></html>';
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
        $a === null ? 'system' : (KUDIX_IS_TENANT ? 'tenant_user' : (KUDIX_IS_CUSTOMER ? 'customer' : 'platform_admin')), $a['id'] ?? null, $a['full_name'] ?? $auto[1] ?? null,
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
    $rgb = array_map('hexdec', str_split(substr($c, 1), 2)); $dark = implode(',', array_map(static fn($v) => (int) ($v * .78), $rgb));
    return '<style nonce="' . KUDIX_NONCE . '">:root{--k-royal:' . $c . ';--k-royal-dark:rgb(' . $dark . ');--bs-link-color-rgb:' . implode(',', $rgb) . ';--bs-link-hover-color-rgb:' . $dark . '}</style>';
}
/** Address of a shared static file. It changes when the file changes, so browsers never use an old copy. */
function asset(string $path): string { return '../assets/' . $path . '?v=' . (int) @filemtime(dirname(__DIR__) . '/assets/' . $path); }
function html_head(string $title): void
{
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="theme-color" content="#181430"><title>' . e($title) . ' | KUDIX Micro Banking</title><link rel="icon" type="image/png" sizes="48x48" href="' . asset('images/icon-48.png') . '"><link rel="icon" type="image/png" sizes="192x192" href="' . asset('images/icon-192.png') . '"><link rel="apple-touch-icon" href="' . asset('images/icon-192.png') . '"><link rel="preload" href="../assets/vendor/onest/onest-latin.woff2" as="font" type="font/woff2" crossorigin>'
        . '<link rel="stylesheet" href="../assets/vendor/bootstrap/bootstrap.min.css"><link rel="stylesheet" href="../assets/vendor/fontawesome/css/all.min.css"><link rel="stylesheet" href="' . asset('css/kudix.css') . '">' . brand_style() . '</head>';
}
function show_flash(): void
{
    if (live_request()) { return; }
    $icons = ['success' => 'circle-check', 'danger' => 'circle-exclamation', 'warning' => 'triangle-exclamation', 'info' => 'circle-info'];
    foreach ($_SESSION['flash'] ?? [] as [$type, $text]) { echo '<div class="alert alert-' . e($type) . '" role="' . ($type === 'success' ? 'status' : 'alert') . '"><i class="fa-solid fa-' . ($icons[$type] ?? 'circle-info') . '" aria-hidden="true"></i><span>' . e($text) . '</span></div>'; }
    unset($_SESSION['flash']);
}
function initials(string $name): string { preg_match_all('/(?<!\S)\p{L}/u', $name, $x); return $x[0] === [] ? '' : mb_strtoupper($x[0][0] . (count($x[0]) > 1 ? end($x[0]) : '')); }
/** Address of a customer's photo, or null when there is none or the person may not see it. */
function photo_url(int|string|null $id): ?string
{
    static $known = []; $id = (int) $id;
    if ($id > 0 && !array_key_exists($id, $known)) {
        if (KUDIX_IS_CUSTOMER) { $known[$id] = $id === (int) ($GLOBALS['kudixAccount']['customer_id'] ?? 0) && !empty($GLOBALS['kudixAccount']['photo_path']) ? 'download.php?type=photo&v=' . substr(md5($GLOBALS['kudixAccount']['photo_path']), 0, 8) : null; }
        $c = KUDIX_IS_TENANT ? one('SELECT id, photo_path, branch_id, assigned_officer_id, created_by FROM customers WHERE tenant_id = ? AND id = ? AND photo_path IS NOT NULL', [$GLOBALS['kudixAccount']['tenant_id'], $id]) : null;
        if (!KUDIX_IS_CUSTOMER) { $known[$id] = $c !== null && photo_visible($c) ? 'download.php?type=customer_photo&size=s&id=' . $id . '&v=' . substr(md5($c['photo_path']), 0, 8) : null; }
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
/** A row of figure cards. Each is [label, shown value, icon, colour, note, note colour]. Colours: violet, green, red, amber, blue, ink. Note colours: good, bad, warn. */
function figure_cards(array $cards): void
{
    if ($cards === []) { return; }
    echo '<dl class="k-figures">';
    foreach ($cards as $c) { echo '<div class="is-' . $c[3] . '"><dt>' . e($c[0]) . '</dt><dd>' . e($c[1]) . '</dd>' . (($c[4] ?? '') !== '' ? '<dd class="k-fig-note' . (($c[5] ?? '') !== '' ? ' is-' . $c[5] : '') . '">' . e($c[4]) . '</dd>' : '') . '<dd class="k-fig-icon" aria-hidden="true"><i class="fa-solid fa-' . $c[2] . '"></i></dd></div>'; }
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
    html_head($title); $place = function_exists('sign_in_place') ? sign_in_place() : null; $where = KUDIX_IS_TENANT ? 'Institution workspace' : (KUDIX_IS_CUSTOMER ? 'Customer access' : 'Platform administration');
    echo '<body class="k-auth k-away ' . (KUDIX_PORTAL === 'platform' ? 'is-platform' : 'is-tenant') . '">' . away_sky() . '<main class="k-auth-box k-glass"><div class="k-auth-head"><a class="k-away-mark k-auth-logo' . ($place !== null ? ' is-pair' : '') . '" href="../index.php" aria-label="KUDIX Micro Banking, about">' . ($place !== null ? logo_pair($place['name'], $place['logo']) : '<span class="k-plate is-kudix">' . logo_html() . '</span>') . '</a><p class="k-away-org k-auth-portal" data-where="' . $where . '">' . ($place !== null ? e($place['name']) : $where) . '</p><h1>' . e($title) . '</h1><p class="k-lead">' . e($lead) . '</p></div>';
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
        ['I am an institution or a customer', 'wrong page staff bank customer savings', 'This page is only for the KUDIX team. Staff and customers have their own sign-in pages.', [['Staff sign-in', '../tenant/login.php'], ['Customer sign-in', '../customer_portal/login.php']]],
        ['My code is not accepted', 'two factor authenticator code phone wrong time', 'Check that the clock of your phone is set automatically, then use the newest code. Without your phone, ask a colleague of the platform team who manages accounts.', []]]]; }
    if (KUDIX_IS_CUSTOMER) { return ['hello' => 'Hello. I can help with signing in to see your accounts.', 'topics' => [
        ['How do I start?', 'first time new register join account begin starting code', 'Visit your branch with your ID. They give you a username and a starting code, which works for 72 hours. Then choose "Use your starting code" and set a password.', [['Use your starting code', 'activate.php']]],
        ['I forgot my password', 'reset lost password remember', 'If your institution has your email, choose "Forgot your password?". Otherwise visit your branch; they check who you are and give you a new starting code.', [['Forgot your password?', 'forgot_password.php']]],
        ['What is the institution code?', 'institution code short name', 'It is the short code of your savings or microfinance institution. It is printed or told to you with your username. Your branch can repeat it.', []],
        ['I am locked out', 'locked blocked many wrong attempts', 'After several wrong passwords the account rests for a while. Wait and try again, or ask your branch.', []],
        ['Someone asked for my password or PIN', 'fraud scam call stolen thief pin password safe', 'Do not give it. Nobody from your institution should ever ask for your password, PIN or starting code. Tell your branch at once; they can stop the access.', []]]]; }
    return ['hello' => 'Hello. I can help with signing in.', 'topics' => [
        ['I forgot my password', 'reset lost password remember', 'Choose "Forgot your password?" if you have an email address in KUDIX. Otherwise your administrator can make a reset link for you.', [['Forgot your password?', 'forgot_password.php']]],
        ['What is the institution code?', 'institution code short name', 'It is the short code of your institution. Your administrator gave it to you with your username, and it is the same for all your colleagues.', []],
        ['I am locked out', 'locked blocked many wrong attempts unlock', 'After several wrong passwords the account is locked for a while. Wait and try again, or ask your administrator to unlock it.', []],
        ['My code is not accepted', 'two factor authenticator code phone wrong time lost', 'Check that the clock of your phone is set automatically, then use the newest code. If you lost the phone, your administrator can turn two-factor sign-in off after checking who you are.', []],
        ['Where do I manage all institutions?', 'platform super admin administrator owner add institution tenants several companies kudix team', 'That is done in the platform area, which has its own sign-in with an email address. An account of one institution cannot open it. After signing in there, choose Institutions in the menu.', [['Platform sign-in', '../super_admin/login.php']]],
        ['I am a customer', 'customer savings loan balance account portal', 'Customers have their own sign-in page.', [['Customer sign-in', '../customer_portal/login.php']]]]];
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
/** Whether the only accounts this person works with are guarantee funds, as for the General Manager, the accountant and the cashiers. */
function gf_only(): bool
{
    static $only = null; return $only ??= !q("SELECT EXISTS (SELECT 1 FROM roles r JOIN role_permissions x ON x.tenant_id = r.tenant_id AND x.role_id = r.id JOIN permissions p ON p.id = x.permission_id AND p.code IN ('savings_products.view','savings_accounts.create','savings_transactions.transfer','susu_accounts.view','fixed_deposits.view') WHERE r.tenant_id = ? AND r.is_active = 1)", [(int) ($GLOBALS['kudixAccount']['tenant_id'] ?? 0)])->fetchColumn();
}
/** Loan applications that the signed-in person may approve or refuse now, oldest first. Never those they made or assessed. */
function loans_to_decide(int $t): array
{
    $a = $GLOBALS['kudixAccount']; $s = $a['permissions']['loan_applications.approve'] ?? null; if ($s === null || !in_array('loans', $a['modules'], true)) { return []; } $ids = $a['branch_ids'] ?: [0]; $me = $a['id'];
    return q("SELECT a.id, a.application_number, a.requested_amount, a.submitted_at, a.customer_id, c.display_name, p.name AS product, u.full_name AS maker FROM loan_applications a JOIN customers c ON c.tenant_id = a.tenant_id AND c.id = a.customer_id JOIN loan_products p ON p.tenant_id = a.tenant_id AND p.id = a.loan_product_id LEFT JOIN users u ON u.tenant_id = a.tenant_id AND u.id = a.created_by LEFT JOIN loan_product_stages s ON s.tenant_id = a.tenant_id AND s.id = a.current_stage_id
        WHERE a.tenant_id = ? AND a.status = 'in_review' AND a.created_by <> ? AND (s.role_id IS NULL OR s.role_id IN (SELECT r.role_id FROM user_roles r WHERE r.tenant_id = a.tenant_id AND r.user_id = ? AND (r.valid_from IS NULL OR r.valid_from <= UTC_DATE()) AND (r.valid_to IS NULL OR r.valid_to >= UTC_DATE()))) AND NOT EXISTS (SELECT 1 FROM loan_assessments z WHERE z.tenant_id = a.tenant_id AND z.loan_application_id = a.id AND z.assessed_by = ? AND z.created_at >= a.submitted_at) AND NOT EXISTS (SELECT 1 FROM loan_approvals z WHERE z.tenant_id = a.tenant_id AND z.loan_application_id = a.id AND z.decided_by = ? AND z.decision = 'approved' AND z.created_at >= a.submitted_at)"
        . ($s === 'tenant' ? '' : ' AND a.branch_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')') . ' ORDER BY a.submitted_at, a.id LIMIT 100', [$t, $me, $me, $me, $me, ...($s === 'tenant' ? [] : $ids)])->fetchAll();
}
/** Frame for signed-in pages: top bar with menus, then the page. A page about one customer passes [ID, name] to show the picture beside the title. Items before the first heading stand alone; the others open from their heading. */
function page_start(string $title, string $lead = '', ?array $customer = null): void
{
    $a = $GLOBALS['kudixAccount']; $here = basename((string) $_SERVER['SCRIPT_NAME']); $gf = KUDIX_IS_TENANT && gf_only();
    $menu = KUDIX_IS_CUSTOMER
        ? [['dashboard.php', 'Overview', 'house', null], ['accounts.php', 'Accounts', 'piggy-bank', null], ['loans.php', 'Loans', 'hand-holding-hand', null, 'loans'], ['statements.php', 'Statements', 'file-lines', null], ['notices.php', 'Notices', 'bell', null], ['profile.php', 'My details', 'user', null]]
        : (KUDIX_IS_TENANT
        ? [['dashboard.php', 'Dashboard', 'gauge-high', 'dashboard.view'], $gf ? ['take_deposit.php', 'Deposits', 'money-bill-transfer', ['savings_transactions.deposit', 'loans.repay']] : ['counter.php', 'Counter', 'money-bill-transfer', ['savings_transactions.deposit', 'savings_transactions.withdraw', 'savings_transactions.transfer'], 'savings'], ['customers.php', 'Customers', 'address-book', 'customers.view'], ['balance.php', 'Balance check', 'scale-balanced', 'loans.view', 'loans'], ['approvals.php', 'Approvals', 'circle-check', 'approvals.view'],
            ['', $gf ? 'Guarantee fund' : 'Savings'], ['savings_accounts.php', $gf ? 'GF accounts' : 'Savings accounts', $gf ? 'shield-halved' : 'piggy-bank', 'savings_accounts.view', 'savings'], ['savings_transactions.php', $gf ? 'GF transactions' : 'Transactions', 'receipt', 'savings_transactions.view', 'savings'], ...($gf ? [['counter.php', 'Pay back GF', 'hand-holding-dollar', 'savings_transactions.withdraw', 'savings']] : []), ['fixed_deposits.php', 'Fixed deposits', 'vault', 'fixed_deposits.view', 'fixed_deposits'], ['savings_products.php', 'Savings products', 'sliders', 'savings_products.view', 'savings'], ['deposit_products.php', 'Deposit products', 'list-check', 'fixed_deposits.edit', 'fixed_deposits'],
            ['', 'Cash'], ['till.php', 'My till', 'cash-register', 'teller_sessions.open', 'savings'], ...($gf ? [] : [['take_deposit.php', 'GF and loan deposits', 'money-bill-transfer', ['savings_transactions.deposit', 'loans.repay'], 'loans']]), ['call_over.php', 'Call over report', 'clipboard-check', 'deposit_checks.view'], ['cash.php', 'Tills and vaults', 'vault', ['tellers.view', 'cash.view', 'teller_sessions.view'], 'savings'], ['cash_book.php', 'Cash book', 'book', 'cash.view', 'savings'], ['deposit_reconcile.php', 'Deposit reconciliation', 'check-double', 'deposit_checks.view'], ['day_close.php', 'Day close', 'calendar-check', 'periods.view'], ['payments.php', 'Payments', 'mobile-screen', 'payments.view', 'payments'], ['payment_reconcile.php', 'Provider reconciliation', 'right-left', 'payments.reconcile', 'payments'],
            ['', 'Susu'], ['collect.php', 'Collect', 'hand-holding-dollar', 'susu_collections.create', 'susu'], ['susu_payout.php', 'Pay out', 'money-bill-wave', 'susu_payouts.create', 'susu'], ['susu_accounts.php', 'Susu accounts', 'book-open', 'susu_accounts.view', 'susu'], ['remittances.php', 'Collector cash', 'wallet', 'remittances.view', 'susu'], ['routes.php', 'Routes', 'route', 'routes.view', 'susu'], ['field_monitor.php', 'Field monitor', 'satellite-dish', 'susu_collections.view', 'susu'], ['susu_report.php', 'Susu report', 'chart-column', 'susu_collections.view', 'susu'], ['susu_products.php', 'Susu products', 'list-check', 'susu_products.view', 'susu'],
            ['', 'Loans'], ['loan_applications.php', 'Applications', 'file-signature', 'loan_applications.view', 'loans'], ['loans.php', 'Loans', 'hand-holding-hand', 'loans.view', 'loans'], ['loan_repay.php', $gf ? 'Pay a loan from the GF' : 'Take repayment', 'coins', 'loans.repay', 'loans'], ['credit_officers.php', 'Cashiers and PAR', 'user-tie', 'loans.view', 'loans'], ['loan_report.php', 'Loan report', 'chart-pie', 'loans.view', 'loans'], ['loan_products.php', 'Loan products', 'sliders', 'loan_products.view', 'loans'],
            ['', 'Agents'], ['agent_desk.php', 'Serve customers', 'store', 'agent_services.create', 'agents'], ['agent_settle.php', 'Settle with agent', 'handshake', 'agent_settlements.create', 'agents'], ['agents.php', 'Agents', 'shop', 'agents.view', 'agents'], ['field_monitor.php', 'Field monitor', 'satellite-dish', 'agents.view', 'agents'], ['agent_report.php', 'Agent report', 'chart-line', 'agents.view', 'agents'], ['agent_rules.php', 'Agent services', 'percent', 'agents.view', 'agents'],
            ['', 'Expenses'], ['expenses.php', 'Expenses', 'file-invoice-dollar', 'expenses.view', 'expenses'], ['other_income.php', 'Other income', 'circle-dollar-to-slot', 'other_income.view', 'expenses'], ['budgets.php', 'Budgets', 'bullseye', 'budgets.view', 'expenses'], ['expense_report.php', 'Spending report', 'chart-column', 'expenses.view', 'expenses'], ['expense_setup.php', 'Categories and suppliers', 'tags', 'expenses.view', 'expenses'],
            ['', 'Accounting'], ['accounting.php', 'Accounting overview', 'scale-balanced', ['journals.view', 'accounts.view', 'reports_financial.view'], 'accounting'], ['journals.php', 'Journals', 'book-journal-whills', 'journals.view', 'accounting'], ['chart_of_accounts.php', 'Chart of accounts', 'sitemap', 'accounts.view', 'accounting'], ['financial_statements.php', 'Financial statements', 'file-lines', 'reports_financial.view', 'accounting'], ['bank_accounts.php', 'Bank accounts', 'building-columns', 'bank_accounts.view', 'accounting'], ['reconciliations.php', 'Reconciliations', 'check-double', 'reconciliations.view', 'accounting'], ['cash_differences.php', 'Shortages and overages', 'plus-minus', 'journals.view', 'accounting'], ['loan_provisions.php', 'Loan provisions', 'umbrella', 'journals.view', 'accounting'], ['interest_corrections.php', 'Interest corrections', 'pen-to-square', 'savings_interest.post', 'accounting'], ['periods.php', 'Periods', 'calendar-days', 'periods.view', 'accounting'], ['posting_accounts.php', 'Posting accounts', 'arrows-split-up-and-left', 'gl_mappings.view', 'accounting'],
            ['', 'Reports'], ['reports.php', 'All reports', 'chart-column', ['reports_customers.view', 'reports_savings.view', 'reports_loans.view', 'reports_cash.view', 'reports_financial.view']], ['analytics.php', '12-month trends', 'chart-line', ['reports_customers.view', 'reports_savings.view', 'reports_loans.view', 'reports_financial.view']],
            ['', 'Administration'], ['branches.php', 'Branches', 'code-branch', 'branches.view'], ['areas.php', 'Areas', 'map-location-dot', 'areas.view'], ['staff.php', 'Staff', 'users', 'staff.view'], ['security_check.php', 'Security check', 'shield-halved', ['staff.view', 'audit.view']], ['roles.php', 'Roles', 'user-shield', 'roles.view'], ['settings.php', 'Settings', 'gear', 'settings.view'], ['rules.php', 'Rules and reminders', 'bell', 'settings.view'], ['subscription.php', 'Subscription', 'file-invoice', 'settings.view'], ['messages.php', 'Messages', 'message', 'messages.view', 'messaging'], ['sms_settings.php', 'SMS settings', 'comment-sms', 'integrations.view', 'messaging'], ['integrations.php', 'Connections', 'plug', 'integrations.view'], ['support.php', 'Support', 'life-ring', 'support.view'], ['audit_logs.php', 'Audit log', 'clipboard-list', 'audit.view']]
        : [['dashboard.php', 'Dashboard', 'gauge-high', 'platform_dashboard.view'], ['tenants.php', 'Institutions', 'building-columns', 'platform_tenants.view'],
            ['', 'Revenue'], ['subscriptions.php', 'Subscriptions', 'rotate', 'platform_subscriptions.view'], ['billing.php', 'Billing', 'file-invoice', 'platform_billing.view'], ['plans.php', 'Plans', 'layer-group', 'platform_plans.view'], ['reports.php', 'Reports', 'chart-column', 'platform_reports.view'],
            ['', 'Support'], ['tickets.php', 'Support tickets', 'life-ring', 'platform_tickets.view'], ['support_access.php', 'Support access', 'key', 'platform_support_access.view'], ['announcements.php', 'Announcements', 'bullhorn', 'platform_announcements.view'], ['institution_emails.php', 'Emails to institutions', 'envelope', 'platform_settings.view'],
            ['', 'Administration'], ['admins.php', 'Platform team', 'users-gear', 'platform_admins.view'], ['providers.php', 'Providers', 'plug', 'platform_settings.view'], ['ai_settings.php', 'Assistant', 'comment-dots', 'platform_settings.view'], ['health.php', 'System health', 'heart-pulse', 'platform_settings.view'], ['settings.php', 'Settings', 'gear', 'platform_settings.view'], ['audit_logs.php', 'Audit log', 'clipboard-list', 'platform_audit.view']]);
    // An institution that works only with loans and the guarantee fund sees a short menu. Every other page stands on Find a task.
    $GLOBALS['kudixPages'] = []; if ($gf) {
        $all = []; $under = ''; foreach ($menu as $m) { if ($m[0] === '') { $under = $m[1]; continue; } $all[$m[0]] ??= $m; $GLOBALS['kudixPages'][$under !== '' ? $under : 'Everyday'][$m[0]] = $m; } $menu = []; $decides = can('approvals.approve') || can('loan_applications.approve');
        foreach (['' => ['dashboard.php' => '', 'take_deposit.php' => 'Deposit', 'customers.php' => '', 'loan_applications.php' => 'Loan applications', 'loans.php' => '', 'call_over.php' => 'Call over', 'balance.php' => 'Reconcile', 'approvals.php' => '', 'till.php' => '', 'day_close.php' => ''],
            'Accounts' => ['expenses.php' => '', 'other_income.php' => '', 'bank_accounts.php' => '', 'cash.php' => '', 'cash_book.php' => '', 'journals.php' => '', 'chart_of_accounts.php' => '', 'financial_statements.php' => ''],
            'Settings' => ['branches.php' => '', 'areas.php' => '', 'staff.php' => '', 'roles.php' => '', 'settings.php' => '', 'sms_settings.php' => '', 'audit_logs.php' => ''],
            'More' => ['savings_accounts.php' => '', 'savings_transactions.php' => '', 'counter.php' => '', 'loan_repay.php' => '', 'credit_officers.php' => '', 'loan_products.php' => '', 'reports.php' => 'Reports', 'support.php' => '']] as $under => $list) { if ($under !== '' && ($decides || $under === 'More')) { $menu[] = ['', $under]; } foreach ($list as $to => $as) { if (isset($all[$to]) && ($decides || ($to !== 'approvals.php' && !in_array($under, ['Accounts', 'Settings'], true)))) { $menu[] = [$to, $as !== '' ? $as : $all[$to][1]] + $all[$to]; } } }
        $menu[] = ['guide.php', 'All tasks', 'circle-question', null];
    }
    $new = KUDIX_IS_CUSTOMER ? [] : (KUDIX_IS_TENANT
        ? [['customer_add.php', 'Customer', 'user-plus', 'customers.create'], ['savings_open.php', 'Savings account', 'piggy-bank', 'savings_accounts.create', 'savings'], ['deposit_open.php', 'Fixed deposit', 'vault', 'fixed_deposits.create', 'fixed_deposits'], ['susu_open.php', 'Susu account', 'book-open', 'susu_accounts.create', 'susu'], ['loan_apply.php', 'Loan application', 'file-signature', 'loan_applications.create', 'loans'], ['payment_new.php', 'Payment', 'mobile-screen', 'payments.create', 'payments'], ['expense.php?new=1', 'Expense', 'file-invoice-dollar', 'expenses.create', 'expenses'], ['journal_new.php', 'Accounting entry', 'book-journal-whills', 'journals.create', 'accounting'], ['staff_member.php', 'Staff member', 'user-tie', 'staff.create']]
        : [['add_tenant.php', 'Institution', 'building-columns', 'platform_tenants.create'], ['announcements.php', 'Announcement', 'bullhorn', 'platform_announcements.create']]);
    $parents = ['customer.php' => 'customers.php', 'customer_add.php' => 'customers.php', 'customer_import.php' => 'customers.php', 'portal_access.php' => 'customers.php', 'savings_account.php' => 'savings_accounts.php', 'savings_open.php' => 'savings_accounts.php', 'statement.php' => 'savings_accounts.php', 'receipt.php' => 'savings_transactions.php', 'fixed_deposit.php' => 'fixed_deposits.php', 'deposit_open.php' => 'fixed_deposits.php', 'deposit_receipt.php' => 'fixed_deposits.php', 'deposit_certificate.php' => 'fixed_deposits.php', 'expense.php' => 'expenses.php', 'payment.php' => 'payments.php', 'payment_new.php' => 'payments.php', 'susu_account.php' => 'susu_accounts.php', 'susu_open.php' => 'susu_accounts.php', 'susu_statement.php' => 'susu_accounts.php', 'susu_receipt.php' => 'susu_accounts.php', 'collection_sheet.php' => 'routes.php', 'loan_apply.php' => 'loan_applications.php', 'loan_application.php' => 'loan_applications.php', 'loan.php' => 'loans.php', 'loan_receipt.php' => 'loans.php', 'loan_agreement.php' => 'loans.php', 'loan_statement.php' => 'loans.php', 'agent.php' => 'agents.php', 'agent_receipt.php' => can('agents.view') ? 'agents.php' : 'agent_desk.php', 'agent_statement.php' => can('agents.view') ? 'agents.php' : 'agent_desk.php', 'journal.php' => 'journals.php', 'journal_new.php' => 'journals.php', 'ledger.php' => 'chart_of_accounts.php', 'bank_statement.php' => 'bank_accounts.php', 'bank_reconcile.php' => 'bank_accounts.php', 'staff_member.php' => 'staff.php', 'add_tenant.php' => 'tenants.php', 'tenant_profile.php' => 'tenants.php', 'invoice.php' => 'billing.php', 'support_view.php' => 'support_access.php'];
    $current = $parents[$here] ?? $here; $back = ''; $icon = static fn(string $n): string => '<i class="fa-solid fa-' . $n . '" aria-hidden="true"></i>';
    $allowed = static fn(array $m): bool => (!isset($m[4]) || in_array($m[4], $a['modules'], true)) && ($m[3] === null || array_filter((array) $m[3], 'can') !== []);
    // Requests of other people that wait in this person's branches. Someone who only asks sees no number.
    $wait = 0; if (KUDIX_IS_TENANT && can('approvals.approve') && (($s = $a['permissions']['approvals.view'] ?? 'own') !== 'own')) { $ids = $a['branch_ids'] ?: [0]; $wait = (int) q("SELECT COUNT(*) FROM approval_requests WHERE tenant_id = ? AND status = 'pending' AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) AND requested_by <> ?" . ($s === 'tenant' ? '' : ' AND branch_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')'), [$a['tenant_id'], $a['id'], ...($s === 'tenant' ? [] : $ids)])->fetchColumn(); }
    if (KUDIX_IS_TENANT && can('approvals.view')) { $wait += count(loans_to_decide((int) $a['tenant_id'])); }
    $item = static fn(array $m, string $class): string => '<li><a class="' . $class . ($gf && $m[0] === 'take_deposit.php' ? ' k-gold' : '') . ($m[0] === $current ? ' active" aria-current="page' : '') . '" href="' . $m[0] . '">' . $icon($m[2]) . '<span>' . e($m[1]) . '</span>' . ($m[0] === 'approvals.php' && $wait > 0 ? '<b class="k-badge">' . ($wait > 99 ? '99+' : $wait) . '<span class="visually-hidden"> waiting</span></b>' : '') . '</a></li>';
    $groups = []; $g = '';
    foreach ($menu as $m) { if ($m[0] === '') { $g = $m[1]; continue; } if (!$allowed($m)) { continue; } $groups[$g][] = $m; if ($m[0] === $current && ($current !== $here || (isset($_GET['id']) && in_array($here, ['other_income.php', 'budgets.php', 'integrations.php'], true)))) { $back = '<a class="k-back" href="' . $m[0] . '">' . e($m[1]) . '</a>'; } }
    $bar = '';
    foreach ($groups as $g => $items) {
        if ($g === '' || count($items) === 1) { foreach ($items as $m) { $bar .= $item($m, 'k-nav-link'); } continue; }
        $on = in_array($current, array_column($items, 0), true);
        $bar .= '<li class="dropdown"><button type="button" class="k-nav-link dropdown-toggle' . ($on ? ' active' : '') . '" data-bs-toggle="dropdown" data-bs-display="static" aria-expanded="false">' . e($g) . ($on ? '<span class="visually-hidden"> (current section)</span>' : '') . '</button><ul class="dropdown-menu' . (count($items) > 7 ? ' k-menu-wide' : '') . '">' . implode('', array_map(static fn($m) => $item($m, 'dropdown-item'), $items)) . '</ul></li>';
    }
    // Where the page belongs: shown as a trail in the page header.
    $trail = ''; foreach ($groups as $g => $items) { foreach ($items as $m) { if ($m[0] === $current) { $trail = $g; } } } $GLOBALS['kudixPages'] = array_filter(array_map(static fn($items) => array_filter($items, $allowed), $GLOBALS['kudixPages']));
    $gold = $gf && (can('savings_transactions.deposit') || can('loans.repay')) ? '<a class="k-new k-new-gold d-lg-none" href="take_deposit.php">Deposit</a>' : '';
    $new = array_values(array_filter($new, $allowed)); $name = (string) $a['full_name']; $initials = initials($name); $org = KUDIX_PORTAL !== 'platform' ? $a['tenant_name'] : 'KUDIX platform';
    $seek = array_filter(KUDIX_IS_TENANT ? ['customers.view', 'savings_accounts.view', 'susu_accounts.view', 'loans.view', 'loan_applications.view', 'fixed_deposits.view', 'expenses.view', 'agents.view', 'journals.view', 'staff.view'] : ['platform_tenants.view', 'platform_billing.view', 'platform_tickets.view', 'platform_admins.view'], 'can') !== []; $hint = KUDIX_IS_TENANT ? 'Search customers, accounts, loans' : 'Search institutions, invoices, tickets';
    html_head($title);
    echo '<body class="k-app ' . (KUDIX_PORTAL === 'platform' ? 'is-platform' : 'is-tenant') . '"><a class="visually-hidden-focusable k-skip" href="#content">Skip to content</a><header class="k-head"><div class="k-wrap k-head-top"><button class="k-menu-btn d-lg-none" type="button" data-bs-toggle="offcanvas" data-bs-target="#menu" aria-controls="menu" aria-label="Open menu">' . $icon('bars') . '</button><a class="k-home-link" href="dashboard.php" aria-label="KUDIX Micro Banking, dashboard"><span class="k-plate is-kudix">' . logo_html() . '</span></a>'
        . '<div class="k-org">' . (($own = org_logo()) !== null ? '<span class="k-plate"><img class="k-org-logo" src="' . e($own) . '" alt=""></span>' : '') . '<span class="k-org-name">' . e($org) . '</span></div>'
        . ($seek && $here !== 'search.php' ? '<form class="k-seek" role="search" action="search.php" method="get"><i class="fa-solid fa-magnifying-glass" aria-hidden="true"></i><input type="search" name="q" id="seek" maxlength="100" autocomplete="off" placeholder="' . $hint . '" aria-label="' . $hint . '" aria-controls="seekList"><kbd aria-hidden="true">/</kbd><div class="k-seek-list" id="seekList" role="region" aria-label="Search results" hidden></div></form>' : '')
        . '<div class="k-tools">' . $gold . ($seek ? '<a class="k-seek-link" href="search.php" aria-label="Search">' . $icon('magnifying-glass') . '</a>' : '')
        . (count($new) === 1 ? '<a class="k-new" href="' . $new[0][0] . '" aria-label="New ' . e(lcfirst($new[0][1])) . '">' . $icon('plus') . '<span>' . e($new[0][1]) . '</span></a>' : '')
        . (count($new) > 1 ? '<div class="dropdown"><button type="button" class="k-new dropdown-toggle" data-bs-toggle="dropdown" data-bs-display="static" aria-expanded="false">' . $icon('plus') . '<span>New</span></button><ul class="dropdown-menu dropdown-menu-end">' . implode('', array_map(static fn($m) => '<li><a class="dropdown-item" href="' . $m[0] . '">' . $icon($m[2]) . '<span>' . e($m[1]) . '</span></a></li>', $new)) . '</ul></div>' : '')
        . (KUDIX_PORTAL !== 'platform' ? '<a class="k-bell" href="' . (KUDIX_IS_TENANT ? 'notifications.php' : 'notices.php') . '" data-live="bell" aria-label="Notices' . (($n = (int) q('SELECT COUNT(*) FROM notifications WHERE tenant_id = ? AND ' . (KUDIX_IS_TENANT ? 'user_id' : 'customer_portal_user_id') . ' = ? AND read_at IS NULL', [$a['tenant_id'], $a['id']])->fetchColumn()) > 0 ? ", $n unread" : '') . '">' . $icon('bell') . ($n > 0 ? '<span aria-hidden="true">' . ($n > 99 ? '99+' : $n) . '</span>' : '') . '</a>' : '')
        . '<div class="dropdown"><button type="button" class="k-me dropdown-toggle" data-bs-toggle="dropdown" data-bs-display="static" aria-expanded="false" aria-label="Your account, ' . e($name) . '"><span class="k-avatar" aria-hidden="true">' . e($initials) . '</span><span class="k-me-name">' . e($name) . '</span></button><div class="dropdown-menu dropdown-menu-end"><p class="k-me-head"><strong>' . e($name) . '</strong><span>' . e($org) . '</span></p><a class="dropdown-item' . ($here === 'security.php' ? ' active" aria-current="page' : '') . '" href="security.php">' . $icon('shield-halved') . '<span>My security</span></a>' . (KUDIX_IS_TENANT && can('integrations.edit') && in_array('messaging', $GLOBALS['kudixAccount']['modules'], true) ? '<a class="dropdown-item' . ($here === 'sms_settings.php' ? ' active" aria-current="page' : '') . '" href="sms_settings.php">' . $icon('comment-sms') . '<span>SMS settings</span></a>' : '') . (KUDIX_IS_TENANT ? '<a class="dropdown-item' . ($here === 'guide.php' ? ' active" aria-current="page' : '') . '" href="guide.php">' . $icon('circle-question') . '<span>Find a task</span></a>' : '') . (KUDIX_SLOTS ? '<a class="dropdown-item" href="login.php?other=1" target="_blank" rel="noopener">' . $icon('user-plus') . '<span>Open another account</span></a>' : '') . '<form method="post" action="logout.php">' . csrf_field() . '<button class="dropdown-item" type="submit">' . $icon('right-from-bracket') . '<span>Sign out</span></button></form></div></div></div></div>'
        . '<nav class="k-nav offcanvas-lg offcanvas-start" id="menu" tabindex="-1" aria-label="Main menu"><div class="k-nav-top d-lg-none"><span class="k-plate is-kudix">' . logo_html() . '</span><button type="button" class="btn-close" data-bs-dismiss="offcanvas" data-bs-target="#menu" aria-label="Close menu"></button></div><ul class="k-wrap k-nav-list">' . $bar . '</ul></nav></header><div class="k-body">';
    if (KUDIX_IS_TENANT && $a['tenant_status'] === 'read_only') { echo '<div class="k-banner" role="status">Your institution is in read-only mode. You can view and export records, but not change them.</div>'; }
    if (KUDIX_IS_TENANT && can('settings.view') && ($notice = renewal_notice((int) $a['tenant_id'])) !== null) { echo '<div class="k-banner" role="status">' . e($notice) . ' <a href="subscription.php">View subscription</a></div>'; }
    if (KUDIX_IS_TENANT && one("SELECT id FROM support_access_grants WHERE tenant_id = ? AND status = 'approved' AND expires_at > UTC_TIMESTAMP() LIMIT 1", [$a['tenant_id']]) !== null) { echo '<div class="k-banner" role="status">KUDIX support currently has approved read-only access. An administrator can end it on the Support page.</div>'; }
    echo '<main id="content" class="k-content" data-left="' . (int) $a['seconds_left'] . '" data-idle="' . (int) $a['session_idle_minutes'] * 60 . '"' . ' data-who="' . substr(hash('sha256', KUDIX_PORTAL . ':' . $a['id']), 0, 12) . '" data-name="' . e($name) . '"' . (KUDIX_IS_CUSTOMER ? '' : ' data-mark="' . live_mark() . '"') . '>' . letterhead() . '<div class="k-title">' . ($here === 'dashboard.php' ? '' : '<nav class="k-crumbs" aria-label="Where you are"><a href="dashboard.php">' . (KUDIX_IS_CUSTOMER ? 'Overview' : 'Dashboard') . '</a>' . ($trail !== '' ? '<span>' . e($trail) . '</span>' : '') . $back . '</nav>') . ($customer !== null ? '<div class="k-title-who">' . customer_face(...$customer) . '<div>' : '') . '<h1>' . e($title) . '</h1>' . ($lead !== '' ? '<p class="k-lead">' . e($lead) . '</p>' : '') . ($customer !== null ? '</div></div>' : '') . '</div>';
    show_flash();
}
function page_end(): void
{
    $a = $GLOBALS['kudixAccount'];
    echo '</main><footer class="k-foot"><span>' . e(KUDIX_PORTAL !== 'platform' ? (string) ($a['tenant_name'] ?? '') . ', with KUDIX Micro Banking' : 'KUDIX Micro Banking, platform administration') . '</span><nav aria-label="Help">' . (KUDIX_IS_TENANT ? '<a href="guide.php">Find a task</a>' : '') . '<a href="../index.php">About KUDIX</a><a href="#content" class="k-top">Back to top</a></nav></footer></div><div class="modal fade" id="confirmBox" tabindex="-1" aria-labelledby="confirmTitle" aria-hidden="true"><div class="modal-dialog modal-dialog-centered"><div class="modal-content"><div class="modal-body"><h2 id="confirmTitle" class="h5">Please confirm</h2><p id="confirmText"></p><div class="d-flex justify-content-end gap-2"><button type="button" class="btn btn-outline-secondary" data-bs-dismiss="modal">Cancel</button><button type="button" class="btn btn-danger" id="confirmYes">Continue</button></div></div></div></div></div>' . (KUDIX_IS_CUSTOMER || security_step_needed($a) === null ? chat_box() : '')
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
function badge(string $status): string
{
    $good = ['active', 'paid', 'resolved', 'published', 'approved', 'success', 'posted', 'executed', 'verified', 'held', 'disbursed', 'applied']; $warn = ['trial', 'grace', 'pending', 'invited', 'issued', 'part_paid', 'open', 'in_progress', 'waiting', 'requested', 'read_only', 'draft', 'submitted', 'pending_close', 'dormant', 'incomplete', 'due', 'initiated', 'in_review', 'pending_disbursement']; $bad = ['suspended', 'overdue', 'expired', 'locked', 'denied', 'failed', 'rejected', 'reversed', 'frozen', 'missed', 'in_arrears', 'written_off'];
    return '<span class="k-status ' . (in_array($status, $good, true) ? 'is-good' : (in_array($status, $bad, true) ? 'is-bad' : (in_array($status, $warn, true) ? 'is-warn' : ''))) . '">' . e(ucfirst(str_replace('_', ' ', $status))) . '</span>';
}
/** Returns [page number, SQL limit text]. */
function paging(int $total, int $per = 25): array { $pages = max(1, (int) ceil($total / $per)); $p = min($pages, max(1, (int) input('page', 8, $_GET))); return [$p, $pages, " LIMIT $per OFFSET " . ($p - 1) * $per]; }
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
/** Keeps a list of savings accounts to guarantee funds for someone who works only with those. */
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
// Notices inside KUDIX for staff, and messages to customers by SMS or email.
//
//  * A message is written in the same transaction as the event, so it exists only when the event was saved. A job sends it afterwards.
//  * Nothing is written unless the institution switched the message on, has a working provider and the customer agreed to that channel.
//  * The dedupe key makes a repeated event queue its message once.

// Event => [name, what the text may contain, starting text]. Every text may also use {name}, {institution} and {date}.
const MESSAGE_EVENTS = [
    'customer.registered' => ['New customer registered', ['number'], 'Dear {name}, thank you for joining us. Your customer number is {number}. {institution}'],
    'customer.approved' => ['Registration approved', ['number'], 'Dear {name}, your registration is approved. You can now open and use accounts with us. {institution}'],
    'receipt.cancelled' => ['Receipt cancelled', ['amount', 'receipt', 'account'], 'Dear {name}, receipt {receipt} of {amount} on {account} was cancelled on {date}. If you did not expect this, call us at once. {institution}'],
    'customer.kyc' => ['Identity must be checked again', [], 'Dear {name}, we need to check your identity details again. Please visit us with a valid ID. {institution}'],
    'customer.updated' => ['Details changed', ['what'], 'Dear {name}, we changed your {what} in our records on {date}. If this was not you, call us at once. {institution}'],
    'customer.status' => ['Customer closed, inactive or active again', ['status'], 'Dear {name}, your customer record with us is now {status}. Please contact us if you have a question. {institution}'],
    'customer.birthday' => ['Birthday wish', [], 'Dear {name}, happy birthday! We wish you good health and joy in the year ahead. {institution}'],
    'savings.opened' => ['Savings account opened', ['account', 'product'], 'Dear {name}, your {product} account {account} is open. {institution}'],
    'savings.deposit' => ['Deposit received', ['amount', 'account', 'balance', 'receipt'], 'Dear {name}, {amount} was paid into your account {account} on {date}. Balance {balance}. Receipt {receipt}. {institution}'],
    'savings.withdrawal' => ['Withdrawal', ['amount', 'account', 'balance', 'receipt'], 'Dear {name}, {amount} was taken from your account {account} on {date}. Balance {balance}. Receipt {receipt}. If this was not you, call us at once. {institution}'],
    'savings.transfer' => ['Transfer between accounts', ['amount', 'account', 'balance', 'receipt'], 'Dear {name}, a transfer of {amount} was made on your account {account} on {date}. Balance {balance}. Receipt {receipt}. {institution}'],
    'savings.charge' => ['Charge taken', ['amount', 'account', 'balance', 'receipt'], 'Dear {name}, a charge of {amount} was taken from your account {account} on {date}. Balance {balance}. {institution}'],
    'savings.interest' => ['Interest received', ['amount', 'account', 'balance', 'receipt'], 'Dear {name}, interest of {amount} was added to your account {account} on {date}. Balance {balance}. {institution}'],
    'savings.low' => ['Low balance', ['account', 'balance'], 'Dear {name}, your account {account} is down to {balance} on {date}. {institution}'],
    'savings.missed' => ['Missed savings contributions', ['account', 'missed', 'amount'], 'Dear {name}, {missed} contributions of {amount} on your savings account {account} have not been paid. Please pay or contact us. {institution}'],
    'savings.dormant' => ['Account became dormant', ['account'], 'Dear {name}, your account {account} is now dormant because it was not used for a long time. Please visit us to use it again. {institution}'],
    'savings.active' => ['Account can be used again', ['account'], 'Dear {name}, your account {account} can be used again. {institution}'],
    'savings.closed' => ['Savings account closed', ['account'], 'Dear {name}, your account {account} was closed on {date}. If you did not ask for this, call us at once. {institution}'],
    'savings.frozen' => ['Account frozen', ['account'], 'Dear {name}, no money can move on your account {account} for now. Please contact us. {institution}'],
    'savings.held' => ['Amount held', ['amount', 'account'], 'Dear {name}, {amount} on your account {account} is held for now and cannot be withdrawn. Please contact us. {institution}'],
    'savings.released' => ['Held amount released', ['amount', 'account'], 'Dear {name}, {amount} on your account {account} is no longer held. {institution}'],
    'susu.opened' => ['Susu account opened', ['account', 'amount', 'start'], 'Dear {name}, your susu account {account} is open. You save {amount} each time, starting on {start}. {institution}'],
    'susu.contribution' => ['Susu contribution', ['amount', 'account', 'balance', 'receipt'], 'Dear {name}, we received your susu of {amount} on {date}. Total saved {balance}. Receipt {receipt}. {institution}'],
    'susu.payout' => ['Susu payout', ['amount', 'account', 'receipt'], 'Dear {name}, your susu payout of {amount} was made on {date}. Receipt {receipt}. {institution}'],
    'susu.missed' => ['Missed susu contributions', ['account', 'missed', 'amount'], 'Dear {name}, {missed} susu contributions of {amount} on account {account} have not been paid. Please pay or contact us. {institution}'],
    'loan.received' => ['Loan application received', ['amount', 'application'], 'Dear {name}, we received your application {application} for a loan of {amount}. We will contact you. {institution}'],
    'loan.approved' => ['Loan approved', ['amount', 'application'], 'Dear {name}, your loan of {amount} was approved. Please visit us to receive it. {institution}'],
    'loan.rejected' => ['Loan not approved', ['application'], 'Dear {name}, we could not approve your loan application {application}. Please visit us to discuss it. {institution}'],
    'loan.disbursed' => ['Loan paid out', ['amount', 'loan', 'first_due'], 'Dear {name}, your loan {loan} of {amount} was paid out on {date}. First repayment is due on {first_due}. {institution}'],
    'loan.fee' => ['Loan fee received', ['amount', 'loan', 'receipt'], 'Dear {name}, we received a fee of {amount} for loan {loan} on {date}. Receipt {receipt}. {institution}'],
    'loan.charged' => ['Charge or penalty added to a loan', ['amount', 'loan', 'reason'], 'Dear {name}, {amount} was added to your loan {loan} on {date}: {reason}. {institution}'],
    'loan.changed' => ['Repayment plan changed', ['loan', 'due', 'end'], 'Dear {name}, the repayment plan of your loan {loan} has changed. The next payment is due on {due} and the last one on {end}. {institution}'],
    'loan.repaid' => ['Loan repayment received', ['amount', 'loan', 'balance', 'receipt'], 'Dear {name}, we received {amount} for loan {loan} on {date}. Still to pay {balance}. Receipt {receipt}. {institution}'],
    'loan.finished' => ['Loan fully paid', ['loan'], 'Dear {name}, your loan {loan} is fully paid. Thank you. {institution}'],
    'loan.due_soon' => ['Repayment coming up', ['amount', 'loan', 'due'], 'Dear {name}, {amount} on loan {loan} is due on {due}. {institution}'],
    'loan.overdue' => ['Loan payment overdue', ['amount', 'loan', 'days'], 'Dear {name}, {amount} on loan {loan} is {days} days late. Please pay today or contact us. {institution}'],
    'deposit.opened' => ['Fixed deposit opened', ['amount', 'deposit', 'maturity', 'interest'], 'Dear {name}, your fixed deposit {deposit} of {amount} is open. It matures on {maturity} with interest of {interest}. {institution}'],
    'deposit.maturing' => ['Fixed deposit about to mature', ['amount', 'deposit', 'maturity'], 'Dear {name}, your fixed deposit {deposit} matures on {maturity} with {amount}. Please tell us whether to pay it out or renew it. {institution}'],
    'deposit.matured' => ['Fixed deposit matured', ['amount', 'deposit', 'interest'], 'Dear {name}, your fixed deposit {deposit} has matured. {amount} is ready for you. {institution}'],
    'deposit.paid' => ['Fixed deposit paid out', ['amount', 'deposit', 'receipt'], 'Dear {name}, {amount} from your fixed deposit {deposit} was paid out on {date}. Receipt {receipt}. {institution}'],
    'deposit.changed' => ['Maturity instruction changed', ['deposit', 'what'], 'Dear {name}, your fixed deposit {deposit} has a new instruction for its maturity: {what}. If you did not ask for this, call us at once. {institution}'],
    'payment.failed' => ['Mobile or bank payment failed', ['amount', 'reference'], 'Dear {name}, the payment of {amount}, reference {reference}, did not go through. Nothing changed on your account with us. {institution}'],
    'portal.invited' => ['Online access opened', ['username'], 'Dear {name}, you can now see your accounts online. Your username is {username}. Ask our staff for your starting code. {institution}'],
    'portal.security' => ['Online password, PIN or sign-in changed', ['what'], 'Dear {name}, {what} on {date}. If this was not you, call us at once. {institution}'],
    'staff.birthday' => ['Birthday wish to staff', [], 'Dear {name}, happy birthday! Thank you for your work. We wish you good health and joy in the year ahead. {institution}'],
];

/** Fills in {words}. Unknown ones are left as they are, so a mistake is easy to see. */
function fill_text(string $text, array $vars): string { $r = []; foreach ($vars as $k => $v) { $r['{' . $k . '}'] = (string) $v; } return strtr($text, $r); }
/** Whether the customer's latest answer allows this channel. */
function agreed_to(int $t, int $customer, string $channel): bool { return (int) q('SELECT granted FROM customer_consents WHERE tenant_id = ? AND customer_id = ? AND consent_type = ? ORDER BY id DESC LIMIT 1', [$t, $customer, $channel])->fetchColumn() === 1; }
/**
 * Queues the message of an event for a customer, on each channel that is switched on and agreed to. $vars may be a function, called only when a message goes out.
 * $phone is only for a changed number: the SMS then goes to the number that was used before.
 */
function tell_customer(int $t, string $event, int $customer, array|callable $vars, string $key, ?string $phone = null): void
{
    // A customer with online access also finds the message under Notices, whichever channels are on.
    $portal = $phone !== null || in_array($event, ['portal.invited', 'portal.security'], true) ? null : one("SELECT id FROM customer_portal_users WHERE tenant_id = ? AND customer_id = ? AND status = 'active'", [$t, $customer]);
    static $on = []; $at = "$t:$event";
    $on[$at] ??= q("SELECT m.id, m.channel, m.subject, m.body, MIN(i.id) AS integration FROM message_templates m JOIN payment_providers p ON p.category = m.channel JOIN tenant_integrations i ON i.tenant_id = m.tenant_id AND i.provider_id = p.id AND i.is_active = 1 WHERE m.tenant_id = ? AND m.event_code = ? AND m.is_active = 1 GROUP BY m.id, m.channel, m.subject, m.body", [$t, $event])->fetchAll();
    if ($on[$at] === [] && $portal === null) { return; }
    $c = one('SELECT c.display_name, c.phone, c.email, t.name AS institution, s.business_date FROM customers c JOIN tenants t ON t.id = c.tenant_id JOIN tenant_settings s ON s.tenant_id = c.tenant_id WHERE c.tenant_id = ? AND c.id = ?', [$t, $customer]); if ($c === null) { return; }
    $fill = static function () use (&$vars, $c): array { return ($vars = is_callable($vars) ? $vars() : $vars) + ['name' => $c['display_name'], 'institution' => $c['institution'], 'date' => (new DateTimeImmutable($c['business_date']))->format(date_style())]; };
    if ($portal !== null) {
        // The message text without its greeting and signature. The same notice is not repeated.
        $text = ucfirst(trim(str_replace(['Dear {name}, ', ' {institution}'], '', MESSAGE_EVENTS[$event][2]))); $text = mb_substr(fill_text($text, $fill()), 0, 500);
        if (one('SELECT id FROM notifications WHERE tenant_id = ? AND customer_portal_user_id = ? AND body = ? AND created_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 90 DAY) LIMIT 1', [$t, $portal['id'], $text]) === null) { q('INSERT INTO notifications (tenant_id, customer_portal_user_id, title, body) VALUES (?,?,?,?)', [$t, $portal['id'], MESSAGE_EVENTS[$event][0], $text]); }
    }
    foreach ($on[$at] as $m) {
        $to = $phone !== null ? ($m['channel'] === 'sms' ? $phone : '') : (string) $c[$m['channel'] === 'sms' ? 'phone' : 'email']; if ($to === '' || !agreed_to($t, $customer, $m['channel'])) { continue; }
        $all = $fill();
        queue_message($t, $m['channel'], $to, $m['subject'] === null ? null : fill_text($m['subject'], $all), fill_text($m['body'], $all), ['integration' => $m['integration'], 'template' => $m['id'], 'customer' => $customer, 'key' => $event . ':' . $m['channel'] . ':' . $key]);
    }
}
/** Tells customers that a receipt was taken back. $who: [customer, amount with currency, account or loan number] for each of them. */
function tell_cancelled(int $t, string $receipt, string $by, array $who): void { foreach ($who as [$customer, $amount, $account]) { tell_customer($t, 'receipt.cancelled', (int) $customer, ['amount' => $amount, 'receipt' => $receipt, 'account' => $account], "$by:$customer"); } }
/** The institution's working SMS connection, and whether staff notices also go out by SMS. */
function sms_route(int $t): ?array
{
    static $r = []; if (!array_key_exists($t, $r)) { $i = one("SELECT i.id, i.settings FROM tenant_integrations i JOIN payment_providers p ON p.id = i.provider_id AND p.code = 'sms_http' WHERE i.tenant_id = ? AND i.is_active = 1 ORDER BY i.id LIMIT 1", [$t]); $r[$t] = $i === null ? null : ['id' => (int) $i['id'], 'staff' => (json_decode((string) $i['settings'], true)['staff'] ?? '') === '1']; } return $r[$t];
}
/** Writes one message to the queue. $o: integration, template, customer, user, key. Returns false when the same message was queued before. */
function queue_message(int $t, string $channel, string $to, ?string $subject, string $body, array $o): bool
{
    return q("INSERT INTO message_logs (tenant_id, integration_id, template_id, customer_id, user_id, channel, recipient, subject, body, status, next_attempt_at, dedupe_key) VALUES (?,?,?,?,?,?,?,?,?, 'queued', UTC_TIMESTAMP(), ?) ON DUPLICATE KEY UPDATE id = id", [$t, $o['integration'] ?? null, $o['template'] ?? null, $o['customer'] ?? null, $o['user'] ?? null, $channel, $to, $subject === null ? null : mb_substr($subject, 0, 190), mb_substr($body, 0, 4000), isset($o['key']) ? substr($o['key'], 0, 120) : null])->rowCount() === 1;
}
/** A notice for one staff member, shown at the bell. It also goes to their phone when the institution chose that under SMS settings. */
function notify_user(int $t, int $user, string $title, string $body, ?string $link = null): void
{
    q('INSERT INTO notifications (tenant_id, user_id, title, body, link) VALUES (?,?,?,?,?)', [$t, $user, mb_substr($title, 0, 190), mb_substr($body, 0, 500), $link]); $sms = sms_route($t); if ($sms === null || !$sms['staff']) { return; }
    $u = one("SELECT u.phone, n.name FROM users u JOIN tenants n ON n.id = u.tenant_id WHERE u.tenant_id = ? AND u.id = ? AND u.status = 'active'", [$t, $user]); if ((string) ($u['phone'] ?? '') !== '') { queue_message($t, 'sms', $u['phone'], null, mb_substr($u['name'] . ': ' . $title . '. ' . $body, 0, 300), ['integration' => $sms['id'], 'user' => $user]); }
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

// KUDIX:BLOCK CREDENTIALS START
// Passwords, encrypted secrets, one-time codes and single-use links.

const KUDIX_ACCOUNT_TYPE = KUDIX_IS_TENANT ? 'tenant_user' : (KUDIX_IS_CUSTOMER ? 'customer' : 'platform_admin');
const KUDIX_ACCOUNT_TABLE = KUDIX_IS_TENANT ? 'users' : (KUDIX_IS_CUSTOMER ? 'customer_portal_users' : 'platform_admins');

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
    q('UPDATE ' . KUDIX_ACCOUNT_TABLE . ' SET password_hash = ?, ' . (KUDIX_IS_CUSTOMER ? '' : 'must_change_password = 0, password_changed_at = UTC_TIMESTAMP(), ') . "failed_logins = 0, locked_until = NULL, status = IF(status = 'invited','active',status) WHERE id = ?", [password_hash($new, PASSWORD_DEFAULT), $a['id']]);
    q("UPDATE auth_sessions SET revoked_at = UTC_TIMESTAMP(), revoke_reason = 'password changed' WHERE account_type = ? AND account_id = ? AND revoked_at IS NULL AND id <> ?", [KUDIX_ACCOUNT_TYPE, $a['id'], $keepSession ?? 0]);
    q('UPDATE auth_tokens SET used_at = UTC_TIMESTAMP() WHERE account_type = ? AND account_id = ? AND used_at IS NULL', [KUDIX_ACCOUNT_TYPE, $a['id']]);
}

/**
 * Tells the owner of an account that something about its security changed, at the bell and, when the institution sends staff notices by SMS, by phone.
 * Never write a password, code or link in it. Platform accounts have no bell; their owners see their sign-ins under "Account and security".
 */
function tell_owner(array $a, string $title, string $body): void
{
    if (KUDIX_PORTAL === 'platform') { return; } if (KUDIX_IS_TENANT) { notify_user((int) $a['tenant_id'], (int) $a['id'], $title, $body, 'security.php'); return; }
    q('INSERT INTO notifications (tenant_id, customer_portal_user_id, title, body, link) VALUES (?,?,?,?,?)', [$a['tenant_id'], $a['id'], $title, $body, 'security.php']);
    $c = q('SELECT customer_id FROM customer_portal_users WHERE tenant_id = ? AND id = ?', [$a['tenant_id'], $a['id']])->fetchColumn(); tell_customer((int) $a['tenant_id'], 'portal.security', (int) $c, ['what' => lcfirst($title)], bin2hex(random_bytes(6)));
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

/** Fingerprint of a customer's starting code. It is tied to one portal account. */
function start_code_hash(int $portalUser, string $code): string { return keyed_hash("portal:$portalUser:" . strtoupper((string) preg_replace('/[^A-Za-z0-9]/', '', $code))); }

/** Creates a single-use link and cancels earlier unused links. Only the hash is stored. */
function create_link(string $purpose, int $accountId, ?int $tenantId, int $minutes): string
{
    $token = bin2hex(random_bytes(32));
    q('UPDATE auth_tokens SET used_at = UTC_TIMESTAMP() WHERE account_type = ? AND account_id = ? AND used_at IS NULL', [KUDIX_ACCOUNT_TYPE, $accountId]);
    q('INSERT INTO auth_tokens (token_hash, purpose, account_type, account_id, tenant_id, expires_at, requested_ip) VALUES (?,?,?,?,?, DATE_ADD(UTC_TIMESTAMP(), INTERVAL ? MINUTE), ?)', [hash('sha256', $token), $purpose, KUDIX_ACCOUNT_TYPE, $accountId, $tenantId, $minutes, client_ip()]);
    return rtrim($GLOBALS['config']['app_url'], '/') . (KUDIX_IS_TENANT ? '/tenant' : (KUDIX_IS_CUSTOMER ? '/customer_portal' : '/super_admin')) . '/reset_password.php?token=' . $token;
}
// KUDIX:BLOCK CREDENTIALS END

// KUDIX:BLOCK PROVIDERS START
// Calls to payment, message and USSD providers. This part only talks to a provider and reports what it said; it never touches balances.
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
    'ussd_http' => ['USSD gateway', 'ussd', false, false, 'ussd', 'ussd'],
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
        'ok_field' => ['Answer: accepted', 'Leave empty when any answer without an error is enough', '', false], 'ok_words' => ['Means accepted', '', 'success,sent,queued,accepted,0', false], 'id_field' => ['Answer: message number', '', 'message_id', false], 'report_id' => ['Delivery report: message number', '', 'message_id', false], 'report_status' => ['Delivery report: status', '', 'status', false], 'delivered_words' => ['Means delivered', '', 'delivered,DELIVRD', false], 'undelivered_words' => ['Means not delivered', '', 'failed,undelivered,rejected,expired', false], 'only_from' => ['Accept alerts only from', 'Internet addresses of your provider, separated by commas. Ask them for the list. Empty accepts every address', '', false]],
    'ussd' => ['session_field' => ['Request: session number', '', 'sessionId', true], 'phone_field' => ['Request: phone', '', 'phoneNumber', true], 'text_field' => ['Request: what was typed', '', 'text', true], 'text_mode' => ['Typed text is', 'all (everything so far, joined by *) or last (only the latest)', 'all', true], 'answer' => ['Answer as', 'text (CON or END before the words) or json', 'text', true], 'code' => ['Short code', 'Shown to staff, for example *713*55#', '', false], 'only_from' => ['Accept requests only from', 'Internet addresses of your provider, separated by commas. Ask them for the list. Empty accepts every address', '', false]],
];
const OPEN_SECRETS = ['payment' => ['username' => ['API username', 'Only for "basic"', '', false], 'secret' => ['API key, token or password', '', '', false], 'sign_key' => ['Signing key for alerts', '', '', false]], 'sms' => ['username' => ['API username', 'Only for "basic"', '', false], 'secret' => ['API key, token or password', '', '', false]], 'ussd' => []];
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

// KUDIX:BLOCK MAIL START
// Email through a mail server (SMTP), without other software.

/** Sends one plain-text email. $s: host, port, security (tls, ssl or none), username, password, from, from_name. Returns [sent, what the server said, worth trying again]. */
function smtp_send(array $s, string $to, string $subject, string $body, string $id = '', bool $testOnly = false): array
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
    $mail = 'Date: ' . gmdate('D, d M Y H:i:s') . " +0000\r\nFrom: " . ($name !== '' ? (preg_match('/^[\x20-\x7e]*$/', $name) ? '"' . addcslashes($name, '"\\') . '"' : $word($name)) . ' ' : '') . "<$from>\r\nTo: <$to>\r\nSubject: " . $word($subject) . "\r\nMessage-ID: <" . ($id !== '' ? preg_replace('/[^A-Za-z0-9.-]/', '', $id) : bin2hex(random_bytes(12))) . '@' . substr((string) strrchr($from, '@'), 1) . ">\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" . chunk_split(base64_encode($body), 76, "\r\n");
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

// KUDIX:BLOCK OUTBOX START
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
// KUDIX:BLOCK OUTBOX END

const SMS_GROUPS = ['customer' => ['Customers', null], 'savings' => ['Savings', 'savings'], 'susu' => ['Susu', 'susu'], 'loan' => ['Loans', 'loans'], 'deposit' => ['Fixed deposits', 'fixed_deposits'], 'payment' => ['Mobile and bank payments', 'payments'], 'portal' => ['Online access', 'customer_portal'], 'staff' => ['Staff', null]];
// Left off at the start. An account may be frozen or held because of an investigation, which the customer must not hear about too early.
const SMS_OFF_AT_FIRST = ['savings.frozen', 'savings.held', 'savings.released'];

$me = require_login(); require_permission('integrations.view'); $t = (int) $me['tenant_id']; if (!in_array('messaging', $me['modules'], true)) { kudix_stop(403, 'Not in your plan', 'SMS messages are not part of your KUDIX plan.'); }
$live = $me['tenant_status'] !== 'read_only'; $edit = $live && can('integrations.edit'); $test = $edit && can('integrations.test'); $pick = $live && can('messages.edit'); $send = $live && can('messages.send');
$provider = one("SELECT id, is_active FROM payment_providers WHERE code = 'sms_http'"); $find = static fn(): int => (int) q("SELECT i.id FROM tenant_integrations i JOIN payment_providers p ON p.id = i.provider_id AND p.code = 'sms_http' WHERE i.tenant_id = ? ORDER BY i.is_active DESC, i.id LIMIT 1", [$t])->fetchColumn();
$events = []; foreach (MESSAGE_EVENTS as $k => $v) { $g = strtok($k, '.'); $g = $g === 'receipt' ? 'customer' : $g; if (SMS_GROUPS[$g][1] === null || in_array(SMS_GROUPS[$g][1], $me['modules'], true)) { $events[$g][$k] = $v; } }
/** Switches the SMS of one event on or off and keeps its wording. */
$switch = static function (string $event, bool $on) use ($t): void { q("INSERT INTO message_templates (tenant_id, event_code, channel, locale, body, is_active) VALUES (?,?, 'sms', 'en', ?, ?) ON DUPLICATE KEY UPDATE is_active = VALUES(is_active)", [$t, $event, MESSAGE_EVENTS[$event][2], (int) $on]); };
$old = [];
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check(); $do = input('do', 10); $perm = ['save' => 'integrations.edit', 'on' => 'integrations.edit', 'off' => 'integrations.edit', 'which' => 'messages.edit', 'send' => 'messages.send'][$do] ?? null; if ($perm === null) { redirect('sms_settings.php'); } require_permission($perm); require_writable_tenant('messaging'); if (in_array($do, ['save', 'on'], true)) { confirm_person(); } $said = 'Saved.'; $id = $find();
    if ($do === 'send') {
        set_time_limit(90); [$n, $bad, $busy] = send_waiting($t, 15, 60); $left = (int) q("SELECT COUNT(*) FROM message_logs WHERE tenant_id = ? AND status = 'queued'", [$t])->fetchColumn();
        audit('message.sent_now', 'success', ['after' => ['sent' => $n, 'not_sent' => $bad]]); flash($busy || $bad > 0 ? 'warning' : 'success', $busy ? 'Messages are being sent right now.' : number_format($n) . ' sent' . ($bad > 0 ? ', ' . number_format($bad) . ' not sent. See the reason under Messages, Sent messages' : '') . '.' . ($left > 0 ? ' ' . number_format($left) . ' still waiting.' : '')); redirect('sms_settings.php');
    }
    $to = '';
    $ok = attempt(function () use ($do, $t, $me, $provider, $events, $switch, $test, &$id, &$said, &$to): void {
        $x = $id > 0 ? integration($t, $id, true) : null; if ($id > 0) { q('SELECT id FROM tenant_integrations WHERE tenant_id = ? AND id = ? FOR UPDATE', [$t, $id]); }
        if ($do === 'which') {
            $want = is_array($_POST['events'] ?? null) ? $_POST['events'] : []; $on = []; $now = q("SELECT event_code, is_active FROM message_templates WHERE tenant_id = ? AND channel = 'sms' AND locale = 'en'", [$t])->fetchAll(PDO::FETCH_KEY_PAIR);
            foreach ($events as $list) { foreach (array_keys($list) as $k) { $yes = in_array($k, $want, true); if ($yes) { $on[] = $k; } if ($yes !== (bool) ($now[$k] ?? false) || !array_key_exists($k, $now)) { $switch($k, $yes); } } }
            if ($x !== null && can('integrations.edit')) { $staff = input('staff', 1) === '1' ? '1' : '0'; if (($x['set']['staff'] ?? '0') !== $staff) { q('UPDATE tenant_integrations SET settings = ?, updated_by = ? WHERE tenant_id = ? AND id = ?', [json_encode(['staff' => $staff] + $x['set'], JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), $me['id'], $t, $id]); } }
            audit('message_choice.changed', 'success', ['after' => ['sms' => $on, 'staff' => $staff ?? null]]); $said = $on === [] ? 'Saved. No SMS goes to customers.' : 'Saved. ' . count($on) . (count($on) === 1 ? ' message goes' : ' messages go') . ' out by SMS.'; return;
        }
        if ($do === 'on' || $do === 'off') { need($x !== null, 'Fill in the settings first.'); need($do === 'off' || str_starts_with((string) $x['last_test_result'], 'OK'), 'Send a test SMS first.'); q('UPDATE tenant_integrations SET is_active = ?, updated_by = ? WHERE tenant_id = ? AND id = ?', [(int) ($do === 'on'), $me['id'], $t, $id]); audit('integration.switched_' . $do, 'success', ['target_type' => 'integration', 'target_id' => $id]); tell_own($t, 'staff.connection', "switched SMS $do"); $said = $do === 'on' ? 'SMS is on.' : 'SMS is off. Nothing is sent until you switch it on again.'; return; }
        need(!empty($provider['is_active']) || $x !== null, 'KUDIX has not switched SMS on for institutions yet. The KUDIX team does that in their own area, under Providers.');
        $url = trim(input('url', 1000)); if ($url !== '' && !preg_match('~^[a-z][a-z0-9+.-]*://~i', $url)) { $url = 'https://' . $url; } $u = parse_url($url); $local = !$GLOBALS['isProduction'] && !empty($GLOBALS['config']['allow_local_providers']);
        need(is_array($u) && !empty($u['host']) && !isset($u['user']) && !preg_match('/[\s<>"]/', $url) && ($local || (str_contains($u['host'], '.') && strtolower($u['scheme']) === 'https')), 'Enter the full address from your SMS provider. It must start with https://.');
        $sender = input('sender', 20); need(preg_match('/^(?=.*[A-Za-z])[A-Za-z0-9 ._&-]{3,11}$/', $sender) === 1 || preg_match('/^\+?\d{4,15}$/', $sender) === 1, 'The sender ID has 3 to 11 letters or numbers, exactly as your SMS provider approved it.');
        $key = is_string($_POST['key'] ?? null) ? trim($_POST['key']) : ''; need(strlen($key) <= 2000 && !preg_match('/[\r\n\0\s]/', $key), 'The API key is not valid. Copy it again without spaces.');
        // The call is worked out again only when the address changes, so details corrected under Connections stay.
        $moved = $x === null || ($x['set']['base'] ?? '') !== $url; [$set, $inside] = $moved ? sms_recipe($url) : [$x['set'], '']; if ($x !== null && isset($x['set']['staff'])) { $set['staff'] = $x['set']['staff']; } $set['sender'] = $sender;
        $secrets = $x['secret'] ?? []; if ($key === '' && $inside !== '') { $key = $inside; } $newKey = $key !== '' && $key !== ($secrets['secret'] ?? ''); if ($key !== '') { $secrets['secret'] = $key; } need(($secrets['secret'] ?? '') !== '', $x !== null && $x['unreadable'] ? 'The saved key can no longer be read. Enter the API key again.' : 'Enter the API key.');
        need(!str_contains($set['base'], '{key_secret}') || str_contains($secrets['secret'], ':'), 'This provider gives you two parts. Enter them as one API key with a colon between them, for example clientid:clientsecret.');
        if ($x === null) { q("INSERT INTO tenant_integrations (tenant_id, provider_id, label, environment, updated_by) VALUES (?,?, 'SMS', 'live', ?)", [$t, $provider['id'], $me['id']]); $id = (int) $GLOBALS['db']->lastInsertId(); } if (!isset($secrets['notice_key'])) { $secrets['notice_key'] = bin2hex(random_bytes(24)); q('UPDATE tenant_integrations SET webhook_key_hash = ? WHERE tenant_id = ? AND id = ?', [hash('sha256', $secrets['notice_key']), $t, $id]); }
        $change = $x === null || $newKey || $set != $x['set']; q('UPDATE tenant_integrations SET settings = ?, credentials_encrypted = ?, credentials_hint = ?, updated_by = ?' . ($change ? ', is_active = 0, last_tested_at = NULL, last_test_result = NULL' : '') . ' WHERE tenant_id = ? AND id = ?', [json_encode($set, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), encrypt_secret(json_encode($secrets, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE), "integration:$t:$id"), strlen($secrets['secret']) >= 12 ? substr($secrets['secret'], -4) : null, $me['id'], $t, $id]);
        if ($change) { audit($x === null ? 'integration.added' : 'integration.changed', 'success', ['target_type' => 'integration', 'target_id' => $id, 'after' => ['provider' => 'sms_http', 'sender' => $sender, 'host' => $u['host'], 'key_changed' => $newKey]]); tell_own($t, 'staff.connection', ($x === null ? 'set up' : 'changed') . ' the SMS connection, sender ' . $sender); }
        $phone = input('to', 20); $to = $test && $phone !== '' ? (string) parse_phone($phone) : ''; need(!$test || $phone === '' || $to !== '', 'Enter a Ghana mobile number for the test SMS, for example 024 412 3456.'); if ($to === '') { $said = $change ? 'Saved. Send a test SMS to switch it on.' : 'Saved.'; }
    });
    if ($ok && $do === 'save' && $to !== '') {
        $x = integration($t, $id, true); [$good, , $answer] = send_sms($x, $to, "Test from {$me['tenant_name']}. SMS from KUDIX works.", bin2hex(random_bytes(8))); $first = false;
        $db->beginTransaction(); q('UPDATE tenant_integrations SET last_tested_at = UTC_TIMESTAMP(), last_test_result = ?' . ($good ? ', is_active = 1' : '') . ' WHERE tenant_id = ? AND id = ?', [mb_substr(($good ? 'OK: ' : 'Failed: ') . $answer, 0, 255), $t, $id]); audit('integration.tested', $good ? 'success' : 'failed', ['target_type' => 'integration', 'target_id' => $id]);
        // The first time SMS works, the usual messages are switched on together.
        if ($good && one("SELECT id FROM message_templates WHERE tenant_id = ? AND channel = 'sms' LIMIT 1", [$t]) === null) { $first = true; foreach ($events as $list) { foreach (array_keys($list) as $k) { $switch($k, !in_array($k, SMS_OFF_AT_FIRST, true)); } } audit('message_choice.changed', 'success', ['after' => ['sms' => 'usual messages']]); }
        $db->commit(); flash($good ? 'success' : 'danger', $good ? 'SMS is on. The provider accepted the test, so check the phone.' . ($first ? ' The messages ticked below now go out by themselves.' : '') : 'Your settings are saved, but the test failed. ' . $answer); redirect('sms_settings.php');
    }
    if ($ok) { flash('success', $said); redirect('sms_settings.php'); } if ($do !== 'save') { redirect('sms_settings.php'); } $old = array_filter($_POST, 'is_string');
}
$id = $find(); $i = $id > 0 ? integration($t, $id, $edit) : null; $on = $i !== null && (bool) $i['is_active']; $saved = $i !== null && $i['credentials_encrypted'] !== null; $day = gmdate('Y-m-d H:i:s', (new DateTimeImmutable('today', new DateTimeZone((string) q('SELECT timezone FROM tenant_settings WHERE tenant_id = ?', [$t])->fetchColumn())))->getTimestamp());
$n = one("SELECT COALESCE(SUM(status = 'queued'),0) AS waiting, COALESCE(SUM(status IN ('sent','delivered') AND sent_at >= ?),0) AS sent, COALESCE(SUM(status = 'failed' AND updated_at >= ?),0) AS failed, COALESCE(SUM(status = 'queued' AND attempts = 0 AND created_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 5 MINUTE)),0) AS late FROM message_logs WHERE tenant_id = ? AND channel = 'sms' AND (status = 'queued' OR updated_at >= ?)", [$day, $day, $t, $day]);
$people = one("SELECT COUNT(*) AS n, COALESCE(SUM((SELECT z.granted FROM customer_consents z WHERE z.tenant_id = c.tenant_id AND z.customer_id = c.id AND z.consent_type = 'sms' ORDER BY z.id DESC LIMIT 1) = 1),0) AS yes FROM customers c WHERE c.tenant_id = ? AND c.status = 'active' AND c.phone IS NOT NULL AND c.phone <> ''", [$t]);
$have = q("SELECT event_code, is_active FROM message_templates WHERE tenant_id = ? AND channel = 'sms' AND locale = 'en'", [$t])->fetchAll(PDO::FETCH_KEY_PAIR);
page_start('SMS settings', 'Connect your SMS provider and choose which messages go out.');
?>
<?php if (empty($provider['is_active']) && $i === null): ?><div class="alert alert-warning" role="status"><i class="fa-solid fa-circle-info" aria-hidden="true"></i><span>KUDIX has not switched SMS on for institutions yet. The KUDIX team does that in their own area, under Providers.</span></div><?php endif; ?>
<?php if ($i !== null && $i['unreadable']): ?><div class="alert alert-danger" role="alert"><i class="fa-solid fa-circle-exclamation" aria-hidden="true"></i><span>The saved API key can no longer be read. Enter it again. Until then no SMS is sent.</span></div><?php endif; ?>
<?php if ($on && (int) $n['late'] > 0): ?><div class="alert alert-warning" role="status"><i class="fa-solid fa-clock" aria-hidden="true"></i><span><?= number_format((int) $n['late']) ?> SMS <?= (int) $n['late'] === 1 ? 'has' : 'have' ?> waited for more than 5 minutes, so automatic sending does not seem to be running on this server. The person who installed KUDIX can start the messages job. Until then, use the button Send waiting SMS now.</span></div><?php endif; ?>
<?php figure_cards([['SMS', $on ? 'On' : 'Off', 'comment-sms', $on ? 'green' : 'ink', $i === null ? 'Not set up yet' : ($i['last_tested_at'] === null ? 'Not tested yet' : (str_starts_with((string) $i['last_test_result'], 'OK') ? 'Test worked, ' : 'Test failed, ') . local_time($i['last_tested_at']))], ['Sent today', number_format((int) $n['sent']), 'paper-plane', 'violet', (int) $n['failed'] > 0 ? number_format((int) $n['failed']) . ' failed today' : 'None failed today', (int) $n['failed'] > 0 ? 'bad' : ''], ['Waiting', number_format((int) $n['waiting']), 'hourglass-half', (int) $n['waiting'] > 0 ? 'amber' : 'green', 'Ready to be sent'], ['Customers who agreed', number_format((int) $people['yes']), 'user-check', 'blue', 'of ' . number_format((int) $people['n']) . ' active customers with a phone']]); ?>
<section class="k-panel"><div class="k-panel-head"><h2>Your SMS provider</h2><div class="k-actions"><?php if ($edit && $i !== null): ?><?= $on ? post_form('off', '', 'Switch SMS off', 'Switch SMS off? Nothing is sent until you switch it on again.', 'btn-outline-secondary') : (str_starts_with((string) $i['last_test_result'], 'OK') ? post_form('on', '', 'Switch SMS on') : '') ?><?php endif; ?></div></div>
<?php if ($i !== null && $i['last_test_result'] !== null && !str_starts_with((string) $i['last_test_result'], 'OK')): ?><p class="k-wrap-cell"><span class="k-status is-bad">Last test failed</span> <?= e(mb_substr((string) $i['last_test_result'], 8)) ?></p><?php endif; ?>
<?php if (!$edit): ?><dl class="k-facts"><dt>API key</dt><dd><?= $saved ? 'Saved' : 'Not filled in' ?></dd><dt>URL</dt><dd class="text-break"><?= e($i['set']['base'] ?? '-') ?></dd><dt>Sender ID</dt><dd><?= e($i['set']['sender'] ?? '-') ?></dd></dl><?= ask_note('integrations.edit', 'change the SMS settings') ?><?php else: ?>
<?= post_form('save', '<div class="k-grid">' . field('key', 'API key', '', 'password', ['maxlength' => 2000, 'autocomplete' => 'new-password', 'required' => !$saved && !str_contains($old['url'] ?? '', 'key=')], $saved ? 'Saved' . ($i['credentials_hint'] !== null ? ', ends in ' . $i['credentials_hint'] : '') . '. Leave empty to keep it' : 'From your SMS provider. It is stored encrypted') . field('url', 'URL', $old['url'] ?? $i['set']['base'] ?? '', 'text', ['maxlength' => 1000, 'required' => true, 'inputmode' => 'url', 'autocomplete' => 'off', 'spellcheck' => 'false', 'list' => 'known', 'placeholder' => 'https://'], 'The address for sending SMS, from your provider') . field('sender', 'Sender ID', $old['sender'] ?? $i['set']['sender'] ?? '', 'text', ['maxlength' => 16, 'required' => true, 'autocomplete' => 'off'], 'The approved name customers see, up to 11 letters') . ($test ? field('to', 'Send a test SMS to', $old['to'] ?? $me['phone'] ?? '', 'tel', ['maxlength' => 20], 'SMS is switched on when the test works') : '') . '</div>', $test ? 'Save and test' : 'Save') ?>
<datalist id="known"><option value="https://sms.arkesel.com/api/v2/sms/send">Arkesel</option><option value="https://api.mnotify.com/api/sms/quick">mNotify</option><option value="https://smsc.hubtel.com/v1/messages/send">Hubtel</option></datalist>
<details class="mt-3"><summary>If the test does not work</summary><ul class="mb-2"><li>Copy the URL and the API key again from your provider's page.</li><li>The sender ID must be approved by the provider, with the same spelling.</li><li>Some providers show one long link with the phone and message inside it. Paste that whole link as the URL.</li><li>If the provider gives you an ID and a secret, enter both as the API key with a colon between them, such as id:secret.</li><li>Check that your SMS credit is not finished.</li></ul><?php if ($i !== null): ?><p class="mb-0"><a href="integrations.php?id=<?= $id ?>">Open the technical settings</a></p><?php endif; ?></details><?php endif; ?></section>
<section class="k-panel"><h2>Which SMS go out</h2><p>Only customers who agreed to SMS receive them. Record it when you add a customer, or with Send SMS on their page. Birthday wishes go out from 8 in the morning to customers and staff whose date of birth is recorded. Freezing and holds start unticked, because a customer under investigation should not be warned.</p>
<?php $boxes = ''; $bell = '<div class="k-tick"><label class="form-check"><input class="form-check-input" type="checkbox" name="staff" value="1"' . (($i['set']['staff'] ?? '') === '1' ? ' checked' : '') . ($edit && $i !== null ? '' : ' disabled') . '><span class="form-check-label">Notices at the bell, such as requests to approve</span></label></div>';
foreach ($events as $g => $list) { $boxes .= '<fieldset class="k-ticks" ' . ($pick ? '' : 'disabled') . '><legend>' . e(SMS_GROUPS[$g][0]) . '</legend>'; foreach ($list as $k => $v) { $boxes .= '<div class="k-tick"><label class="form-check" title="' . e($v[2]) . '"><input class="form-check-input" type="checkbox" name="events[]" value="' . e($k) . '"' . (($have === [] ? !in_array($k, SMS_OFF_AT_FIRST, true) : !empty($have[$k])) ? ' checked' : '') . '><span class="form-check-label">' . e($v[0]) . '</span></label>' . ($pick ? '<a href="messages.php?' . e(http_build_query(['tab' => 'texts', 'event' => $k, 'channel' => 'sms'])) . '">Wording<span class="visually-hidden"> of ' . e($v[0]) . '</span></a>' : '') . '</div>'; } $boxes .= ($g === 'staff' ? $bell : '') . '</fieldset>'; }
$boxes = '<div class="k-tick-groups">' . $boxes . '</div>';
if ($pick): ?><?php if ($have === []): ?><p class="form-text">These are ticked for you. They start when your first test works, or when you save them here.</p><?php endif; ?><?= post_form('which', $boxes, 'Save choice') ?><?php else: ?><?= $boxes ?><?php endif; ?></section>
<section class="k-panel"><div class="k-panel-head"><h2>Sending</h2><div class="k-actions"><?php if ($send && $on && (int) $n['waiting'] > 0): ?><?= post_form('send', '', 'Send waiting SMS now', '', 'btn-outline-primary') ?><?php endif; ?><?php if (can('messages.view')): ?><a class="btn btn-outline-secondary" href="messages.php?tab=log&amp;channel=sms">See sent SMS</a><?php endif; ?></div></div><p class="mb-0">SMS wait here for a moment and are then sent by the messages job on the server. A message older than one day is not sent any more.</p></section>
<?php
page_end();

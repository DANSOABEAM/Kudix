<?php
declare(strict_types=1);
/**
 * KUDIX MICRO BANKING: super_admin/assistant.php
 * Answers the platform team's questions in the small chat window: how the platform is run, and platform figures the person may already see.
 * It never reads the records of an institution's customers. Nothing is changed here, and questions are not stored.
 * General questions go to the AI model when that is switched on under Assistant; see the block AI for what is sent.
 * Permission: signed in. Each figure needs the same permission as the page it comes from.
 */
const KUDIX_PORTAL = 'platform';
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

/** What more there is to say about a question: steps, reasons and advice. */
const ASSIST_MORE = [
    'How do I add an institution?' => ['Enter the name, a short code, the address, phone and email, and choose the plan. The code is what its people type when they sign in.', 'Upload its logo. It then stands on its pages, receipts and reports, beside the KUDIX logo.', 'Enter the first administrator with an own email address. They get a link and choose their own password.', 'Enter the name that stands as sender on its SMS, if it should differ from the name of the institution.'],
    'How do I suspend an institution?' => ['Read-only is the milder step: people can still look and download, but record nothing.', 'Write the reason. The administrator of the institution is told by email.', 'Reactivate it in the same place. Nothing is lost.'],
    'How do I bill an institution or record a payment?' => ['Open the invoice, enter what was paid, the date and the reference.', 'When the invoice is fully paid, the subscription goes on by itself.', 'A part payment stays on the invoice, and the rest stays due.'],
    'How do I look into an institution\'s records?' => ['Choose the institution, say why, and for how long.', 'Its administrator sees the request and approves or refuses it.', 'While you look, a line on every page says so. You can change nothing.'],
    'How do I let the assistant answer any question?' => ['Without it, the assistant answers everything about KUDIX and about microfinance basics from its own texts.', 'With it, any other question goes to the AI service of Anthropic, which costs a little for each answer. Names, phone, account and ID numbers are taken out first.', 'Set a limit for each person and each day, so that the cost stays small.'],
    'How do I set up SMS for all institutions?' => ['Choose your SMS service, enter its key and address, and press the test. A test SMS goes to your own phone.', 'Then switch it on. Institutions never see the key.', 'Below you see the name that stands as sender for each institution. It has at most 11 letters. Change it if the name is cut in an ugly way.', 'Most SMS services in Ghana only accept sender names that were registered with them first. Send them the names in the list.', 'Watch the credit you bought from the SMS service: when it is used up, nothing is sent.'],
    'How do I set up the mail server?' => ['Your email provider gives you the address of the server, the port (often 587) and a password for apps.', 'Gmail needs an app password, not your ordinary password.', 'Send the test to your own address and look in the spam folder too.', 'Links for forgotten passwords, invitations and notices all depend on it.'],
    'Which emails do institutions get?' => ['Links for a new password go to the email address of the person, not to the institution.'],
    'Why can I not see customers of an institution?' => ['This protects the customers and also you: nobody can say that KUDIX changed or read their records in secret.'],
];

$me = require_login(); $today = platform_today(); $topics = []; $mine = [];
$fact = static function (string $permission, string $ask, string $words, callable $answer, bool $when = false) use (&$topics, &$mine): void { if (can($permission)) { $topics[] = ['ask' => $ask, 'words' => $words, 'kind' => 'count', 'answer' => $answer, 'when' => $when]; $mine[] = $ask; } };
/** Work of the platform team. Someone without the right is told so, instead of being sent to a page that refuses them. */
$way = static function (string $permission, string $ask, string $words, string $text, string $label, string $page) use (&$topics, &$mine): void { $may = can($permission); $topics[] = ['ask' => $ask, 'words' => $words, 'kind' => 'how', 'answer' => $may ? ['text' => $text, 'links' => [[$label, $page]]] : ['text' => 'Your role cannot do this. Ask a colleague who manages the platform team to do it, or to change your role.'], 'page' => $page]; if ($may) { $mine[$page] ??= $ask; } };
$know = static function (string $ask, string $words, string $text, array $links = []) use (&$topics): void { $topics[] = ['ask' => $ask, 'words' => $words, 'kind' => 'why', 'answer' => ['text' => $text, 'links' => $links]]; };

$fact('platform_tenants.view', 'How many institutions do we have?', 'institution active trial suspended total number', static function (): array { $c = one("SELECT COUNT(*) AS n, COALESCE(SUM(status IN ('trial','active','grace')),0) AS works, COALESCE(SUM(status = 'trial'),0) AS trial, COALESCE(SUM(status IN ('read_only','suspended')),0) AS held FROM tenants WHERE status <> 'archived'"); return ['text' => 'Institutions now:', 'rows' => [['All', $c['n']], ['Operating', $c['works']], ['Of these on trial', $c['trial']], ['Read-only or suspended', $c['held']]], 'links' => [['Institutions', 'tenants.php']]]; });
$fact('platform_billing.view', 'Which invoices are overdue?', 'invoice unpaid late due billing owe', static function (): array { $r = q("SELECT i.total_amount - i.paid_amount AS due, i.currency, t.name FROM subscription_invoices i JOIN tenants t ON t.id = i.tenant_id WHERE i.status = 'overdue' ORDER BY i.id LIMIT 6")->fetchAll(); return $r === [] ? ['text' => 'No invoice is overdue.', 'links' => [['Billing', 'billing.php']]] : ['text' => 'Overdue, the oldest first:', 'rows' => array_map(static fn($x) => [$x['name'], money($x['due'], $x['currency'])], $r), 'links' => [['Billing', 'billing.php']]]; });
$fact('platform_billing.view', 'How much did institutions pay us today?', 'payment received income revenue money subscription paid', static function (array $when): array { $r = q('SELECT currency, SUM(reversal_of_id IS NULL) AS n, SUM(IF(reversal_of_id IS NULL, amount, -amount)) AS v FROM subscription_payments WHERE paid_at >= ? AND paid_at < ? GROUP BY currency ORDER BY v DESC', [$when[0], shift_days($when[1], 1)])->fetchAll(); return ['text' => ($r === [] ? 'No payment was received ' : 'Received ') . chat_dates($when) . ($r === [] ? '.' : ':'), 'rows' => array_map(static fn($x) => [$x['n'] . ((int) $x['n'] === 1 ? ' payment' : ' payments'), money($x['v'], $x['currency'])], $r), 'links' => [['Billing', 'billing.php']]]; }, true);
$fact('platform_subscriptions.view', 'Which subscriptions end soon?', 'subscription renew expire end trial next month 30 days', static function () use ($today): array { $r = q("SELECT s.current_period_end, t.name FROM subscriptions s JOIN tenants t ON t.id = s.tenant_id WHERE s.status IN ('trial','active','grace') AND s.current_period_end <= ? ORDER BY s.current_period_end LIMIT 6", [shift_days($today, 30)])->fetchAll(); return $r === [] ? ['text' => 'No subscription ends in the next 30 days.'] : ['text' => 'Ending within 30 days:', 'rows' => array_map(static fn($x) => [$x['name'], show_date($x['current_period_end'])], $r), 'links' => [['Subscriptions', 'subscriptions.php']]]; });
$fact('platform_tickets.view', 'Which support tickets are open?', 'ticket support waiting request urgent', static function (): array { $n = (int) q("SELECT COUNT(*) FROM support_tickets WHERE status IN ('open','in_progress','waiting')")->fetchColumn(); return ['text' => $n === 0 ? 'No ticket is open.' : ($n === 1 ? '1 ticket is open.' : "$n tickets are open. The most urgent first:"), 'list' => array_map(static fn($x) => $x['name'] . ': ' . $x['subject'], q("SELECT k.subject, t.name FROM support_tickets k JOIN tenants t ON t.id = k.tenant_id WHERE k.status IN ('open','in_progress','waiting') ORDER BY FIELD(k.priority,'urgent','high','normal','low'), k.id LIMIT 4")->fetchAll()), 'links' => [['Support tickets', 'tickets.php']]]; });
$way('platform_tenants.create', 'How do I add an institution?', 'institution new create register bank', 'Choose New at the top, or Institutions. This creates its head office, roles, starter accounts and first administrator, who gets an invitation link.', 'Add institution', 'add_tenant.php');
$way('platform_tenants.suspend', 'How do I suspend an institution?', 'institution stop block close suspend reactivate', 'Open the institution and use its status. Its people cannot work while it is suspended; its records stay.', 'Institutions', 'tenants.php');
$way('platform_billing.create', 'How do I bill an institution or record a payment?', 'invoice payment billing charge paid money', 'Open Billing, then the invoice. A wrong payment is reversed, never deleted.', 'Billing', 'billing.php');
$way('platform_plans.edit', 'How do I change a plan or its modules?', 'plan price module limit messaging feature', 'Open Plans and edit it. A new price counts for new subscriptions; present ones keep the agreed price.', 'Plans', 'plans.php');
$way('platform_subscriptions.edit', 'How do I move an institution to another plan?', 'subscription plan upgrade change renew', 'Open Subscriptions, then the institution.', 'Subscriptions', 'subscriptions.php');
$way('platform_support_access.request', 'How do I look into an institution\'s records?', 'support access customer record read consent see data', 'Ask under Support access. The institution must approve it first. It is read-only, ends by itself, and every step is recorded.', 'Support access', 'support_access.php');
$way('platform_settings.edit', 'How do I set up SMS for all institutions?', 'sms sms setup provider hubtel arkesel mnotify key sender name connection switch every institution', 'Open SMS under Administration. You enter the key and address of the SMS service once, and every institution can use it at once.', 'SMS', 'sms_settings.php');
$way('platform_settings.edit', 'How do I switch on mobile money providers?', 'provider mobilemoney payment hubtel paystack connection integration switch', 'Under Providers, choose which ones institutions may connect. Each institution enters its own payment keys, because the money goes into its own account.', 'Providers', 'providers.php');
$way('platform_settings.edit', 'How do I let the assistant answer any question?', 'assistant chatbot ai claude general key switch cost', 'Open Assistant under Administration. Enter the key of your own Claude account and switch it on. You choose the model, who may use it and how many questions a day are allowed.', 'Assistant', 'ai_settings.php');
$way('platform_announcements.create', 'How do I tell all institutions something?', 'announcement message notice news maintenance', 'Write it under Announcements. It appears on their dashboards, and goes to their email address if you leave that ticked.', 'Announcements', 'announcements.php');
$way('platform_settings.view', 'Which emails do institutions get?', 'email mail send sent institution notify subscription invoice receive', 'About their plan, invoices and payments, changes to their account, support, announcements, and changes to staff and connections. They go to the email address in the institution\'s record. Under Emails to institutions you see each one and choose the kinds.', 'Emails to institutions', 'institution_emails.php');
$way('platform_tickets.view', 'Who wrote with the contact form?', 'contact form message about page visitor website enquiry write reach', 'Every message from the contact form on About KUDIX is kept under Contact messages, newest first, also when no email could be sent. A Super Admin enters there which address gets them by email.', 'Contact messages', 'contact_messages.php');
$way('platform_settings.edit', 'How do I set up the mail server?', 'email smtp gmail setup server password sending', 'Enter the server, username and password of your email provider, then choose Save and test. Until the test works, no email leaves KUDIX, not even password links.', 'Emails to institutions', 'institution_emails.php');
$way('platform_admins.create', 'How do I add someone to the platform team?', 'admin team colleague new staff role', 'Open Platform team and invite them with the role they need.', 'Platform team', 'admins.php');
$way('platform_audit.view', 'Who changed something on the platform?', 'audit history changed log record', 'The audit log shows who did what, and when. It cannot be changed.', 'Audit log', 'audit_logs.php');
$know('Why can I not see customers of an institution?', 'customer record hidden privacy see data', 'Each institution\'s data belongs to it. The platform team sees it only with that institution\'s consent, read-only and for a limited time.', can('platform_support_access.view') ? [['Support access', 'support_access.php']] : []);
$know('Where do I manage all institutions?', 'institution console manage every one place control', 'You are in the right place. Institutions in the menu lists every one. Open one to change its plan, status or administrator.', can('platform_tenants.view') ? [['Institutions', 'tenants.php']] : []);
$know('How do I change my password?', 'password new security twofactor', 'Open My security, under your name at the top right.', [['My security', 'security.php']]);
$topics[] = ['ask' => 'What can I do with my role?', 'words' => 'role permission allowed rights', 'kind' => 'why', 'answer' => static fn(): array => ['text' => 'Your role is ' . $me['role_name'] . '. You can ask me these:', 'more' => array_slice(array_values($mine), 0, 7)]];

foreach ($topics as &$x) { if (isset(ASSIST_MORE[$x['ask']]) && is_array($x['answer']) && ($x['answer']['links'] ?? null) !== null) { $x['answer']['list'] = ASSIST_MORE[$x['ask']]; } } unset($x);

$page = input('page', 60); $page = ['tenant_profile.php' => 'tenants.php', 'invoice.php' => 'billing.php'][$page] ?? $page; $near = array_column(array_filter($topics, static fn($x) => ($x['page'] ?? '') === $page && in_array($x['ask'], $mine, true)), 'ask');
/** Institutions by name or code, as cards. Only their company data, never their customers. */
$find = static function (string $x): ?array {
    if (!can('platform_tenants.view') || mb_strlen($x) < 2) { return null; } $r = q("SELECT id, name, code, status FROM tenants WHERE name LIKE ? OR code = ? ORDER BY code = ? DESC, status = 'archived', name, id LIMIT 6", ['%' . addcslashes($x, '%_\\') . '%', strtoupper($x), strtoupper($x)])->fetchAll();
    return $r === [] ? null : ['text' => count($r) === 1 ? 'I found one institution:' : 'I found these institutions:', 'cards' => array_map(static fn($i) => ['title' => $i['name'], 'sub' => $i['code'] . ', ' . str_replace('_', ' ', $i['status']), 'to' => 'tenant_profile.php?id=' . $i['id']], array_slice($r, 0, 5)), 'links' => count($r) > 5 ? [['See all', 'tenants.php?search=' . rawurlencode($x)]] : []];
};
$tasks = []; if (can('platform_tenants.view')) { $tasks['institution'] = static fn(string $x): array => $find($x) ?? ['text' => "I found no institution called \"$x\". Check the spelling, or type its code.", 'want' => 'institution', 'hint' => 'Name or code', 'more' => [['Stop', 'cancel']]]; $topics[] = ['ask' => 'Find an institution', 'words' => 'look search open tenant', 'kind' => 'how', 'answer' => ['text' => 'Which institution? Type its name or code.', 'want' => 'institution', 'hint' => 'Name or code', 'more' => [['Stop', 'cancel']]]]; $mine[] = 'Find an institution'; }
$first = static function (string $text) use ($find, $tasks): ?array { if (preg_match('~^(?:please )?(?:find|search(?: for)?|look (?:for|up)|open|show(?: me)?)(?: the)?(?: institution| tenant)?(?: named| called)? ([\p{L}\d][\p{L}\d &.\'-]{1,60})\??$~iu', $text, $m) && !preg_match('~\b(how|what|why|where|when|who|an?|all|institutions?|invoices?|tickets?|plans?|billing|audit|customers?|subscriptions?)\b~i', $m[1])) { return $find(trim($m[1])) ?? (isset($tasks['institution']) ? $tasks['institution'](trim($m[1])) + ['lost' => true] : null); } return null; };
/** What waits for the platform team, for this person's rights. */
$todo = static function () use ($today): array {
    $r = []; $add = static function (string $sql, array $p, string $one, string $more, string $page) use (&$r): void { $n = (int) q("SELECT COUNT(*) $sql", $p)->fetchColumn(); if ($n > 0) { $r[] = [number_format($n) . ' ' . ($n === 1 ? $one : $more), $page]; } };
    if (can('platform_tickets.view')) { $add("FROM support_tickets WHERE status IN ('open','in_progress')", [], 'support ticket is open', 'support tickets are open', 'tickets.php'); }
    if (can('platform_billing.view')) { $add("FROM subscription_invoices WHERE status = 'overdue'", [], 'invoice is overdue', 'invoices are overdue', 'billing.php'); }
    if (can('platform_subscriptions.view')) { $add("FROM subscriptions WHERE status IN ('trial','active','grace') AND current_period_end <= ?", [shift_days($today, 7)], 'subscription ends within 7 days', 'subscriptions end within 7 days', 'subscriptions.php'); }
    return $r;
};
chat_run($topics, ['hello' => 'Hello ' . strtok((string) $me['full_name'], ' ') . '. Ask me how to run the platform, for figures of any month, or type "find" and the name of an institution.', 'start' => array_slice(array_values(array_unique([...array_slice($near, 0, 2), ...array_slice(array_values(array_filter($mine, 'is_string')), 0, 3), ...(isset($tasks['institution']) ? ['Find an institution'] : []), 'What can I do with my role?'])), 0, 5), 'todo' => $todo, 'first' => $first, 'else' => static fn(string $x): ?array => count(explode(' ', $x)) < 5 ? $find($x) : null, 'tasks' => $tasks, 'today' => $today, 'ai' => ai_for($topics, static fn(string $x): array => []), 'ideas' => ['Write a short notice about planned maintenance'], 'help' => ['text' => 'I do not know that. Try other words, such as "add an institution" or "overdue invoices".']]);

<?php
declare(strict_types=1);
/**
 * KUDIX MICRO BANKING: customer_portal/accounts.php
 * The customer's savings, susu and fixed deposit accounts, and the latest entries of one of them.
 *
 * Complete page. Blocks marked KUDIX:BLOCK are identical in every page; edit them in
 * tools/blocks/ and run "php tools/sync_blocks.php --write".
 */
const KUDIX_PORTAL = 'customer';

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

// KUDIX:BLOCK PORTAL START
// Signed-in customer. Every record shown must belong to this customer of this institution; both come from the session, never from the browser.

const PORTAL_MONEY = "status IN ('posted','reversed')";

function load_account(): ?array
{
    global $kudixTimezone;
    if (empty($_SESSION['auth_token'])) { return null; }
    $s = one("SELECT id, account_id, tenant_id, TIMESTAMPDIFF(SECOND, last_seen_at, UTC_TIMESTAMP()) AS idle_seconds, TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(), expires_at) AS open_seconds FROM auth_sessions WHERE session_hash = ? AND account_type = 'customer' AND revoked_at IS NULL AND expires_at > UTC_TIMESTAMP()", [hash('sha256', $_SESSION['auth_token'])]);
    if ($s === null) { return null; }
    $a = one("SELECT p.*, c.display_name AS full_name, c.customer_number, c.customer_type, c.phone AS customer_phone, c.alt_phone, c.email AS customer_email, c.photo_path, c.branch_id, c.assigned_officer_id, t.name AS tenant_name, t.code AS tenant_code, t.status AS tenant_status, t.logo_path, s.brand_primary, s.date_format, s.timezone, s.currency, s.business_date, LEAST(s.session_idle_minutes, 15) AS session_idle_minutes, GREATEST(s.password_min_length, 8) AS password_min_length, 0 AS require_two_factor, 0 AS password_expiry_days
        FROM customer_portal_users p JOIN customers c ON c.tenant_id = p.tenant_id AND c.id = p.customer_id JOIN tenants t ON t.id = p.tenant_id JOIN tenant_settings s ON s.tenant_id = p.tenant_id
        WHERE p.id = ? AND p.tenant_id = ? AND p.status = 'active' AND c.status IN ('active','inactive') AND t.status IN ('trial','active','grace','read_only')", [$s['account_id'], $s['tenant_id']]);
    if ($a !== null) { $a['modules'] = q("SELECT limit_key FROM plan_limits WHERE limit_type = 'module' AND is_enabled = 1 AND plan_id = (SELECT plan_id FROM subscriptions WHERE tenant_id = ? AND status <> 'superseded' ORDER BY id DESC LIMIT 1)", [$a['tenant_id']])->fetchAll(PDO::FETCH_COLUMN); if (!in_array('customer_portal', $a['modules'], true)) { $a = null; } }
    if ($a === null || $s['idle_seconds'] > $a['session_idle_minutes'] * 60) { q('UPDATE auth_sessions SET revoked_at = UTC_TIMESTAMP(), revoke_reason = ? WHERE id = ? AND revoked_at IS NULL', [$a === null ? 'account unavailable' : 'idle timeout', $s['id']]); return null; }
    if ($s['idle_seconds'] >= 30 && !live_request()) { q('UPDATE auth_sessions SET last_seen_at = UTC_TIMESTAMP() WHERE id = ?', [$s['id']]); }
    $a['seconds_left'] = max(0, min($a['session_idle_minutes'] * 60 - (live_request() || $s['idle_seconds'] < 30 ? (int) $s['idle_seconds'] : 0), (int) $s['open_seconds']));
    unset($a['password_hash']); $a['permissions'] = []; $a['branch_ids'] = []; $a['session_id'] = (int) $s['id'];
    $a['two_factor'] = one("SELECT enabled_at FROM auth_two_factor WHERE account_type = 'customer' AND account_id = ? AND enabled_at IS NOT NULL", [$a['id']]) !== null;
    $kudixTimezone = $a['timezone']; $GLOBALS['kudixDateFormat'] = $a['date_format'] ?? null; return $a;
}
$kudixAccount = load_account();

function require_login(bool $allowIncomplete = false): array
{
    if ($GLOBALS['kudixAccount'] !== null) { return $GLOBALS['kudixAccount']; }
    if (live_request()) { while (ob_get_level() > 0) { ob_end_clean(); } http_response_code(401); exit; }
    if (!empty($_SESSION['auth_token'])) { $_SESSION = []; session_regenerate_id(true); flash('warning', 'Your session has ended. Please sign in again.'); }
    redirect('login.php');
}
function security_step_needed(array $a): ?string { return null; }
/** Customers hold no staff permission. */
function can(string $permission): bool { return false; }
function require_module(string $module): void { if (!in_array($module, $GLOBALS['kudixAccount']['modules'], true)) { kudix_stop(404, 'Page not found', 'Your institution does not offer this service online.'); } }
/** One record of the signed-in customer. A record of anyone else is refused and noted. $table is written by the page, never taken from the browser. */
function my_record(string $table, int $id): array
{
    $me = $GLOBALS['kudixAccount']; $r = one("SELECT * FROM $table WHERE tenant_id = ? AND customer_id = ? AND id = ?", [$me['tenant_id'], $me['customer_id'], $id]);
    if ($r === null) { audit('portal.record_refused', 'denied', ['target_type' => $table, 'target_id' => $id]); kudix_stop(404, 'Not found', 'That record does not exist, or is not yours.'); }
    return $r;
}
/** Name and address of the institution, shown when a page is printed. */
function letter_head(string $title): string { return '<div class="k-print-head"><h1 class="h4">' . e($title) . '</h1></div>'; }
/** Notes a download by the customer and sends the file. */
function my_csv(string $code, string $file, array $filters, array $about, array $head, array $rows): never
{
    global $db; $me = $GLOBALS['kudixAccount']; $db->beginTransaction(); q('INSERT INTO export_logs (tenant_id, customer_portal_user_id, report_code, format, filters, row_count, ip_address) VALUES (?,?,?,?,?,?,?)', [$me['tenant_id'], $me['id'], $code, 'csv', json_encode($filters), count($rows), client_ip()]); audit($code . '.exported', 'success', ['after' => $filters + ['rows' => count($rows)]]); $db->commit();
    send_csv($file, [$me['tenant_name'], ...$about], $head, $rows);
}
// KUDIX:BLOCK PORTAL END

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
/** True for a customer's guarantee fund. $a is an account with its product, or with the column is_guarantee_fund. */
function is_gf(array $a): bool { return !empty($a['product']['is_guarantee_fund'] ?? $a['is_guarantee_fund'] ?? 0); }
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
 * $o: prefix, branch, notes, maker, approver, channel, interest_from, interest_to, date, lines (extra journal lines), gf (an approved payment of a loan from its GF).
 */
function post_receipt(int $t, array $day, array &$accounts, array $legs, ?array $till, array $o): string
{
    $legs = array_values(array_filter($legs, static fn($l) => bccomp($l[3], '0', 4) > 0)); need($legs !== [], 'There is nothing to post.'); $had = array_map(static fn($a) => $a['ledger_balance'], $accounts);
    $date = $o['date'] ?? $day['business_date']; $ref = tenant_number($t, 'receipt_' . strtolower($o['prefix']), $o['prefix'] . '-'); $lines = []; $me = $GLOBALS['kudixAccount']['id'] ?? null;
    foreach ($legs as [$id, $type, $side, $amount, $fee]) {
        $a = $accounts[$id]; need($side === 'credit' || !is_gf($a) || ($type === 'withdrawal' && ($o['approver'] ?? null) !== null) || ($type === 'loan_repayment' && !empty($o['gf'])), 'Money leaves a guarantee fund (GF) only after approval: to the customer in cash, or to their loan.');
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
    $floor = in_array('debit', array_column($legs, 2), true) ? policy($t, 'remind.low_balance', $date) : '';
    if ($floor !== '') { foreach (array_unique(array_column($legs, 0)) as $id) { $a = $accounts[$id]; if (bccomp($had[$id], $floor, 4) >= 0 && bccomp($a['ledger_balance'], $floor, 4) < 0 && bccomp($a['ledger_balance'], '0', 4) > 0) { tell_customer($t, 'savings.low', (int) $a['customer_id'], ['account' => $a['account_number'], 'balance' => money($a['ledger_balance'], $a['currency'])], "$ref:$id"); } } }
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
        $a = $accounts[$out]; need(!is_gf($a) || $r['kind'] === 'withdrawal', 'A guarantee fund (GF) cannot be transferred.'); need(!is_gf($a) || $request !== null, 'Taking money out of a guarantee fund (GF) needs approval first.'); check_paying_out($t, $a, $amount, $date); $notes[] = check_signers($t, $a, $r['signers'] ?? []);
        $legs[] = [$out, $r['kind'] === 'transfer' ? 'transfer_out' : 'withdrawal', 'debit', $amount, null]; $total = $amount;
        foreach (fees_due($t, (int) $a['savings_product_id'], $r['kind'], $date, $amount, (int) $day['currency_decimals']) as $f) { $legs[] = [$out, 'fee', 'debit', $f['amount'], $f]; $total = bcadd($total, $f['amount'], 4); }
        need(bccomp(available($a), $total, 4) >= 0, (is_gf($a) ? 'The part of the GF that is not held for a loan is ' : 'The available balance is ') . money(available($a), $a['currency']) . (bccomp($total, $amount, 4) > 0 ? '. This needs ' . money($total, $a['currency']) . ', including fees.' : '.'));
    }
    if ($in !== null) { check_paying_in($t, $accounts[$in], $amount); $legs[] = [$in, $r['kind'] === 'transfer' ? 'transfer_in' : 'deposit', 'credit', $amount, null]; }
    if ($request !== null) { request_done($t, $request); }
    return post_receipt($t, $day, $accounts, $legs, $r['kind'] === 'transfer' ? null : [$till['cash'], $till['session'], $r['kind'] === 'deposit' ? 'in' : 'out', $amount], ['prefix' => ['deposit' => 'DP', 'withdrawal' => 'WD', 'transfer' => 'TR'][$r['kind']], 'branch' => $branch, 'notes' => mb_substr(implode('. ', array_filter($notes)), 0, 500) ?: null, 'maker' => $maker, 'approver' => $request === null ? null : approver_of($t, $request)]);
}
/** Reverses a whole receipt: every savings line, its fee and its cash. $whole is set only when a susu or loan receipt is reversed from its own page. */
function reverse_receipt(int $t, array $day, string $ref, string $reason, int $maker, ?int $approver, bool $whole = false): string
{
    need($whole || preg_match('/^(SP|LD|LR|LF|FO|FP|FB|FR|MP|MW)-/', $ref) !== 1, 'Reverse this from its own page: susu, loan, fixed deposit or payment.');
    $find = static fn(): array => q('SELECT * FROM savings_transactions WHERE tenant_id = ? AND transfer_group = ? ORDER BY id', [$t, $ref])->fetchAll(); $rows = $find(); need($rows !== [], 'That receipt was not found.');
    $cashRow = one("SELECT * FROM cash_transactions WHERE tenant_id = ? AND source_type = 'savings' AND source_reference = ?", [$t, $ref]); $cash = null; $session = null;
    if ($cashRow !== null) { $cash = lock_cash($t, (int) $cashRow['cash_account_id']); $session = till_session($t, (int) $cash['id']); need($session !== null && $session['business_date'] === $day['business_date'], $cash['name'] . ' must be open, because the cash goes back through the same till.'); }
    $accounts = lock_accounts($t, array_column($rows, 'savings_account_id'));
    foreach ($find() as $r) {
        $a = $accounts[(int) $r['savings_account_id']]; need($r['status'] === 'posted' && $r['reversal_of_id'] === null, 'This receipt has already been reversed.'); need(in_array($r['txn_type'], ['deposit', 'withdrawal', 'transfer_in', 'transfer_out', 'fee', 'susu_payout', 'loan_disbursement', 'loan_repayment', 'fixed_deposit'], true), 'Interest cannot be reversed here.');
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
    $p = json_decode($request['payload'], true); $id = (int) $request['subject_id']; $to = $p['payout'] === 'transfer' ? (int) $p['to'] : null; $accounts = lock_accounts($t, array_filter([$id, $to])); $a = $accounts[$id]; need(!is_gf($a), 'A guarantee fund (GF) account closes together with the customer.');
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
// Rules an institution sets itself under Rules and reminders. Each change keeps the date it starts on, so an earlier day keeps its earlier rule.
// Key => [group, name, kind, value when nothing is set, explanation]
const POLICIES = [
    'remind.loan_due_days' => ['Reminders to customers', 'Repayment coming up', 'days', '3', 'Days before the instalment is due. 0 sends none. Loans repaid daily are left out.'],
    'remind.deposit_days' => ['Reminders to customers', 'Fixed deposit about to mature', 'days', '7', 'Days before the maturity date. 0 sends none.'],
    'remind.missed_after' => ['Reminders to customers', 'Missed savings or susu contributions', 'days', '3', 'How many may be missed before the customer is told. 0 sends none. Told again after every 7 more for daily savers, and after each one for others.'],
    'remind.low_balance' => ['Reminders to customers', 'Low savings balance', 'money', '', 'The customer is told when a payment out takes the balance below this amount. Empty sends none.'],
    'loan.payout_by_applicant' => ['Loan payout', 'The cashier who applied may pay out the loan', 'yesno', '0', 'Only after someone else has approved it. When this is off, another cashier or the accountant pays it out.'],
    'calendar.holidays' => ['Public holidays', 'Public holidays', 'dates', '', 'One date on each line, as 2027-03-06. New loan schedules avoid these days when the loan product moves instalments off weekends.'],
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
/** The signed-in teller's own till, locked and open for the current business day. */
function my_till(int $t, array $day): array
{
    $l = one("SELECT * FROM tellers WHERE tenant_id = ? AND user_id = ? AND status = 'active'", [$t, $GLOBALS['kudixAccount']['id']]); need($l !== null, 'You do not have a till. Ask your administrator to set one up.');
    $cash = lock_cash($t, (int) $l['cash_account_id']); $s = till_session($t, (int) $cash['id']);
    need($s !== null, 'Open your till first.'); need($s['business_date'] === $day['business_date'], 'Your till was opened on an earlier business day. Count and close it first.');
    return ['teller' => $l, 'cash' => $cash, 'session' => $s];
}
/** Records one cash movement. $x: journal, date, type, source, reference, customer, notes, maker, approver, reversal_of, reason. */
function move_cash(int $t, array &$cash, ?array $session, string $direction, string $amount, array $x): void
{
    $new = $direction === 'in' ? bcadd($cash['balance'], $amount, 4) : bcsub($cash['balance'], $amount, 4);
    need(bccomp($new, '0', 4) >= 0, 'There is not enough cash in ' . $cash['name'] . '.');
    need($direction === 'out' || $cash['max_balance'] === null || isset($x['reversal_of']) || $x['type'] === 'overage' || bccomp($new, $cash['max_balance'], 4) <= 0, $cash['name'] . ' would hold more than its limit of ' . money($cash['max_balance'] ?? '0', $cash['currency']) . '. Move cash out first.');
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
/** Tells customers that a deposit will soon mature. Each deposit is mentioned once. */
function remind_depositors(int $t, string $from, string $next): void
{
    $days = (int) policy($t, 'remind.deposit_days', $from); if ($days < 1) { return; } $day = static fn(string $d): string => (new DateTimeImmutable($d))->modify("+$days days")->format('Y-m-d');
    foreach (q("SELECT customer_id, deposit_number, currency, principal + expected_interest AS total, maturity_date FROM fixed_deposits WHERE tenant_id = ? AND status = 'active' AND maturity_date > ? AND maturity_date <= ?", [$t, $day($from), $day($next)])->fetchAll() as $d) { tell_customer($t, 'deposit.maturing', (int) $d['customer_id'], ['amount' => money($d['total'], $d['currency']), 'deposit' => $d['deposit_number'], 'maturity' => show_date($d['maturity_date'])], $d['deposit_number']); }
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

$me = require_login(); $t = (int) $me['tenant_id']; $c = (int) $me['customer_id']; $kind = input('kind', 10, $_GET); $id = (int) input('id', 20, $_GET); $today = $me['business_date'];
$tables = ['savings' => 'savings_accounts', 'susu' => 'susu_accounts', 'fixed' => 'fixed_deposits'];
if ($id > 0 && isset($tables[$kind])) {
    $a = my_record($tables[$kind], $id); $cur = $a['currency']; $branch = (string) q('SELECT name FROM branches WHERE tenant_id = ? AND id = ?', [$t, $a['branch_id']])->fetchColumn();
    $product = (string) q('SELECT name FROM ' . ['savings' => 'savings_products', 'susu' => 'susu_products', 'fixed' => 'fixed_deposit_products'][$kind] . ' WHERE tenant_id = ? AND id = ?', [$t, $a[['savings' => 'savings_product_id', 'susu' => 'susu_product_id', 'fixed' => 'fixed_deposit_product_id'][$kind]]])->fetchColumn(); $number = $a[$kind === 'fixed' ? 'deposit_number' : 'account_number'];
    page_start($number, "$product, $branch."); echo '<p class="k-noprint"><a href="accounts.php">All accounts</a></p>';
    if ($kind === 'savings') {
        $free = bcsub($a['ledger_balance'], $a['hold_amount'], 4); figure_cards([['Balance', money($a['ledger_balance'], $cur), 'piggy-bank', 'violet'], ['On hold', money($a['hold_amount'], $cur), 'lock', 'amber'], ['Free of holds', money($free, $cur), 'wallet', 'green']]);
        $rows = array_map(static fn($x) => [$x['txn_date'], ($x['reversal_of_id'] !== null ? 'Reversal, ' : '') . SAVINGS_TYPES[$x['txn_type']], $x['reference'], $x['direction'] === 'credit' ? $x['amount'] : bcmul($x['amount'], '-1', 4), $x['balance_after']], q('SELECT * FROM savings_transactions WHERE tenant_id = ? AND savings_account_id = ? AND ' . PORTAL_MONEY . ' ORDER BY id DESC LIMIT 25', [$t, $id])->fetchAll());
        $facts = ['Account name' => $a['account_name'], 'Status' => ucfirst($a['status']), 'Opened' => show_date($a['opened_on'])] + ($a['target_amount'] !== null ? ['Target' => money($a['target_amount'], $cur) . ($a['target_date'] !== null ? ' by ' . show_date($a['target_date']) : '')] : []);
    } elseif ($kind === 'susu') {
        figure_cards([['Saved', money($a['balance'], $cur), 'book-open', 'green'], ['Each contribution', money($a['contribution_amount'], $cur), 'coins', 'violet'], ['Cycle ends', show_date($a['cycle_end']), 'calendar-day', 'amber']]);
        $rows = array_map(static fn($x) => [$x['txn_date'], ($x['reversal_of_id'] !== null ? 'Reversal, ' : '') . $x['what'], $x['reference'], $x['reversal_of_id'] !== null ? bcmul($x['net'], '-1', 4) : $x['net'], null], q("SELECT * FROM (SELECT journal_entry_id AS j, txn_date, reference, reversal_of_id, 'Contribution' AS what, amount AS net FROM susu_collections WHERE tenant_id = ? AND susu_account_id = ? AND " . PORTAL_MONEY . " UNION ALL SELECT journal_entry_id, txn_date, reference, reversal_of_id, 'Payout, with commission', -gross_amount FROM susu_payouts WHERE tenant_id = ? AND susu_account_id = ? AND " . PORTAL_MONEY . ') x ORDER BY j DESC LIMIT 25', [$t, $id, $t, $id])->fetchAll());
        $facts = ['Status' => ucfirst($a['status']), 'Opened' => show_date($a['opened_on']), 'Cycle' => $a['cycle_no'] . ', from ' . show_date($a['cycle_start'])];
    } else {
        figure_cards([['Principal', money($a['principal'], $cur), 'vault', 'violet'], ['Interest at maturity', money($a['expected_interest'], $cur), 'percent', 'green'], ['Matures', $a['status'] === 'pending' ? 'After approval' : show_date($a['maturity_date']), 'calendar-day', 'amber']]);
        $rows = array_map(static fn($x) => [$x['txn_date'], ($x['reversal_of_id'] !== null ? 'Reversal, ' : '') . DEPOSIT_EVENTS[$x['event_type']], $x['reference'], $x['amount'], null], q("SELECT * FROM fixed_deposit_events WHERE tenant_id = ? AND fixed_deposit_id = ? AND event_type <> 'interest_accrual' AND " . PORTAL_MONEY . ' ORDER BY id DESC', [$t, $id])->fetchAll());
        $facts = ['Status' => ucfirst(str_replace('_', ' ', $a['status'])), 'Interest' => (float) $a['interest_rate'] . '% a year', 'Term' => number_format((int) $a['term_days']) . ' days', 'At maturity' => DEPOSIT_INSTRUCTIONS[$a['maturity_instruction']]];
    }
    ?>
<section class="k-panel"><h2>Details</h2><dl class="k-facts"><?php foreach ($facts as $l => $v): ?><dt><?= e($l) ?></dt><dd><?= e($v) ?></dd><?php endforeach; ?></dl></section>
<section class="k-panel"><div class="k-panel-head"><h2>Latest entries</h2><?php if ($kind !== 'fixed'): ?><a class="btn btn-outline-secondary" href="statements.php?account=<?= $kind . '-' . $id ?>">Statement</a><?php endif; ?></div><?php if ($rows === []): ?><p class="k-empty">No entries yet.</p><?php else: $with = $kind === 'savings'; ?><div class="table-responsive"><table class="table"><thead><tr><th>Date</th><th>What</th><th>Receipt</th><th class="k-num">Amount (<?= e($cur) ?>)</th><?php if ($with): ?><th class="k-num">Balance</th><?php endif; ?></tr></thead><tbody><?php foreach ($rows as $r): ?><tr><td><?= e(show_date($r[0])) ?></td><td><?= e($r[1]) ?></td><td><?= e($r[2]) ?></td><td class="k-num"><?= $kind !== 'fixed' && bccomp((string) $r[3], '0', 4) > 0 ? '+' : '' ?><?= e(money($r[3])) ?></td><?php if ($with): ?><td class="k-num"><?= e(money($r[4])) ?></td><?php endif; ?></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section>
<?php
    page_end(); exit;
}
$lists = [
    'savings' => ['Savings', q('SELECT a.id, a.account_number AS number, a.ledger_balance AS balance, a.status, p.name AS product, p.is_guarantee_fund AS gf FROM savings_accounts a JOIN savings_products p ON p.tenant_id = a.tenant_id AND p.id = a.savings_product_id WHERE a.tenant_id = ? AND a.customer_id = ? ORDER BY a.status = \'closed\', a.id', [$t, $c])->fetchAll(), 'Balance'],
    'susu' => ['Susu', q('SELECT a.id, a.account_number AS number, a.balance, a.status, p.name AS product FROM susu_accounts a JOIN susu_products p ON p.tenant_id = a.tenant_id AND p.id = a.susu_product_id WHERE a.tenant_id = ? AND a.customer_id = ? ORDER BY a.status = \'closed\', a.id', [$t, $c])->fetchAll(), 'Saved'],
    'fixed' => ['Fixed deposits', q("SELECT a.id, a.deposit_number AS number, a.principal AS balance, a.status, CONCAT(p.name, ', matures ', a.maturity_date) AS product, p.name AS plain, a.maturity_date FROM fixed_deposits a JOIN fixed_deposit_products p ON p.tenant_id = a.tenant_id AND p.id = a.fixed_deposit_product_id WHERE a.tenant_id = ? AND a.customer_id = ? AND a.status <> 'cancelled' ORDER BY a.maturity_date DESC", [$t, $c])->fetchAll(), 'Principal'],
];
$lists = ['gf' => ['Guarantee fund (GF)', array_filter($lists['savings'][1], static fn($r) => (int) $r['gf'] === 1), 'Balance']] + $lists; $lists['savings'][1] = array_filter($lists['savings'][1], static fn($r) => (int) $r['gf'] === 0);
page_start('Accounts', 'Choose an account to see its entries.'); $none = true;
foreach ($lists as $k => [$title, $rows, $money]): if ($rows === []) { continue; } $none = false; ?>
<section class="k-panel"><h2><?= $title ?></h2><div class="table-responsive"><table class="table"><thead><tr><th>Account</th><th>Status</th><th class="k-num"><?= $money ?> (<?= e($me['currency']) ?>)</th></tr></thead><tbody><?php foreach ($rows as $r): ?><tr><td><a href="accounts.php?kind=<?= $k === 'gf' ? 'savings' : $k ?>&amp;id=<?= $r['id'] ?>"><?= e($r['number']) ?></a><br><small><?= e($k === 'fixed' ? $r['plain'] . ($r['status'] === 'pending' ? '' : ', matures ' . show_date($r['maturity_date'])) : $r['product']) ?></small></td><td><?= badge($r['status']) ?></td><td class="k-num"><?= e(money($r['balance'])) ?></td></tr><?php endforeach; ?></tbody></table></div></section>
<?php endforeach; if ($none): ?><section class="k-panel"><p class="k-empty">You have no account yet. Visit your branch to open one.</p></section><?php endif;
page_end();

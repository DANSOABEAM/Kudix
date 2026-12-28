<?php
declare(strict_types=1);
/**
 * KUDIX MICRO BANKING: jobs/messages.php
 * Sends waiting SMS and email, among them the emails to institutions, and writes birthday wishes. Run every minute.
 *
 *   php jobs/messages.php
 */
const KUDIX_JOB = 'messages';
const KUDIX_IS_TENANT = true;

// KUDIX:BLOCK JOBCORE START
// Base for scheduled jobs and provider notices: configuration, PDO connection, log and audit. There is no signed-in person.

if (PHP_SAPI !== 'cli' && !defined('KUDIX_WEBHOOK')) { http_response_code(404); exit; }
define('KUDIX_REQUEST_ID', bin2hex(random_bytes(8)));
define('KUDIX_PRIVATE_DIR', rtrim((string) (getenv('KUDIX_PRIVATE') ?: ($_SERVER['KUDIX_PRIVATE'] ?? dirname(__DIR__, 3) . '/kudix_private')), '/\\'));
error_reporting(E_ALL);
const KUDIX_IS_CUSTOMER = false;
set_error_handler(static function (int $no, string $msg, string $file, int $line): bool { if (!(error_reporting() & $no)) { return false; } throw new ErrorException($msg, 0, $no, $file, $line); });

function kudix_log(string $level, string $message): void { error_log(gmdate('Y-m-d\TH:i:s\Z') . " [$level] [" . KUDIX_REQUEST_ID . '] ' . KUDIX_JOB . ' ' . str_replace(["\r", "\n"], ' ', $message) . "\n", 3, KUDIX_PRIVATE_DIR . '/logs/kudix-' . gmdate('Y-m-d') . '.log'); }

$config = is_file(KUDIX_PRIVATE_DIR . '/kudix.json') ? json_decode((string) file_get_contents(KUDIX_PRIVATE_DIR . '/kudix.json'), true) : null;
if (!is_array($config)) { if (PHP_SAPI !== 'cli') { http_response_code(503); exit; } fwrite(STDERR, "KUDIX is not set up yet. Run tools/setup.php first.\n"); exit(1); }
$isProduction = ($config['environment'] ?? 'production') !== 'development';
$db = new PDO(sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $config['db']['host'], (int) ($config['db']['port'] ?? 3306), $config['db']['name']), $config['db']['user'], $config['db']['password'],
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::ATTR_EMULATE_PREPARES => false]);
$db->exec("SET time_zone = '+00:00', sql_mode = 'STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'");

function q(string $sql, array $params = []): PDOStatement
{
    $s = $GLOBALS['db']->prepare($sql);
    foreach (array_values($params) as $i => $v) { $s->bindValue($i + 1, is_bool($v) ? (int) $v : $v, is_int($v) || is_bool($v) ? PDO::PARAM_INT : ($v === null ? PDO::PARAM_NULL : PDO::PARAM_STR)); }
    $s->execute(); return $s;
}
function date_style(): string { return $GLOBALS['kudixDateFormat'] ?? 'd M Y'; }
function flash(string $type, string $message): void { $GLOBALS['jobSaid'][] = $message; }
function input(string $name, int $max = 255, ?array $from = null): string { return ''; }
function one(string $sql, array $params = []): ?array { return q($sql, $params)->fetch() ?: null; }
function audit(string $action, string $result = 'success', array $o = []): void
{
    $json = static fn($v) => $v === null ? null : json_encode($v, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
    q("INSERT INTO audit_logs (tenant_id, branch_id, actor_type, actor_id, actor_name, action, target_type, target_id, result, reason, before_data, after_data, request_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", [$o['tenant_id'] ?? ($GLOBALS['kudixSystem'][0] ?? null), $o['branch_id'] ?? null, $o['actor'][0] ?? 'system', $o['actor'][1] ?? null, $o['actor'][2] ?? 'Job: ' . KUDIX_JOB, $action, $o['target_type'] ?? null, isset($o['target_id']) ? (string) $o['target_id'] : null, $result, $o['reason'] ?? null, $json($o['before'] ?? null), $json($o['after'] ?? null), KUDIX_REQUEST_ID]);
}
// KUDIX:BLOCK JOBCORE END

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

// KUDIX:BLOCK INSTITUTION_SEND START
// Sends waiting emails to institutions. Used by the messages job, and by the button under Emails to institutions.

/** Stops after $seconds. Returns [sent, not sent, true when another run is busy]. */
function send_institution_emails(int $seconds, int $most = 300): array
{
    if ((int) q("SELECT GET_LOCK(CONCAT('kudix_institution_emails_', MD5(DATABASE())), 0)")->fetchColumn() !== 1) { return [0, 0, true]; }
    $began = time(); $done = $failed = 0;
    try {
        $server = mail_server(); $keep = $server === null && !$GLOBALS['isProduction'];
        // An email whose sending was interrupted may have arrived, so it is never sent again by itself.
        q("UPDATE institution_emails SET status = 'failed', server_answer = 'Sending was interrupted. It may have arrived.' WHERE status = 'sending' AND updated_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 10 MINUTE)");
        q("UPDATE institution_emails SET status = 'failed', server_answer = COALESCE(server_answer, 'It waited for more than three days.') WHERE status = 'queued' AND due_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 3 DAY)");
        if ($server === null && !$keep) { return [0, 0, false]; } // they wait until a mail server is set up
        foreach (q("SELECT id FROM institution_emails WHERE status = 'queued' AND next_attempt_at <= UTC_TIMESTAMP() ORDER BY next_attempt_at, id LIMIT $most")->fetchAll(PDO::FETCH_COLUMN) as $id) {
            if (time() - $began > $seconds) { break; } if (q("UPDATE institution_emails SET status = 'sending', attempts = attempts + 1 WHERE id = ? AND status = 'queued'", [$id])->rowCount() !== 1) { continue; } $m = one('SELECT * FROM institution_emails WHERE id = ?', [$id]);
            try {
                if ($keep) { $ok = send_account_message($m['recipient'], $m['subject'], $m['body']); q('UPDATE institution_emails SET status = ?, server_answer = ?, sent_at = ? WHERE id = ?', [$ok ? 'saved' : 'failed', $ok ? 'No mail server is set up, so it was only saved in the private outbox folder.' : 'The private outbox folder could not be written.', $ok ? gmdate('Y-m-d H:i:s') : null, $id]); $ok ? $done++ : $failed++; continue; }
                [$ok, $said, $again] = smtp_send($server, $m['recipient'], $m['subject'], $m['body'], "kudix-institution-$id");
                if ($ok) { q("UPDATE institution_emails SET status = 'sent', server_answer = ?, sent_at = UTC_TIMESTAMP() WHERE id = ?", [mb_substr($said, 0, 500), $id]); $done++; continue; }
                $try = (int) $m['attempts']; q('UPDATE institution_emails SET status = ?, next_attempt_at = DATE_ADD(UTC_TIMESTAMP(), INTERVAL ? MINUTE), server_answer = ? WHERE id = ?', [$again && $try < 5 ? 'queued' : 'failed', [1, 5, 30, 120, 360][min($try, 5) - 1], mb_substr($said, 0, 500), $id]); $failed++;
            } catch (Throwable $x) { $failed++; kudix_log('error', "Institution email $id: " . get_class($x) . ': ' . $x->getMessage()); }
        }
    } catch (PDOException $x) { if ($x->getCode() !== '42S02') { throw $x; } } // the database has not been upgraded to 1.2.0 yet
    finally { q("SELECT RELEASE_LOCK(CONCAT('kudix_institution_emails_', MD5(DATABASE())))"); }
    return [$done, $failed, false];
}
// KUDIX:BLOCK INSTITUTION_SEND END

@touch(KUDIX_PRIVATE_DIR . '/heartbeat-messages.txt'); // Shown under System health.
/**
 * Writes a birthday wish for customers and staff, once a year for each person, between 8 in the morning and 8 in the evening of the institution's own time.
 * It looks once an hour, so somebody added in the morning still gets theirs. In years without 29 February, those birthdays are on the 28th.
 */
function write_birthdays(): int
{
    q("INSERT IGNORE INTO platform_settings (setting_key, setting_value, description) VALUES ('birthdays_checked', '', 'The last hour in which birthdays were looked up')");
    $hour = gmdate('Y-m-d H'); if (q("UPDATE platform_settings SET setting_value = ? WHERE setting_key = 'birthdays_checked' AND setting_value <> ?", [$hour, $hour])->rowCount() === 0) { return 0; } $n = 0;
    foreach (q("SELECT t.id, t.name, s.timezone FROM tenants t JOIN tenant_settings s ON s.tenant_id = t.id WHERE t.status IN ('trial','active','grace') ORDER BY t.id")->fetchAll() as $r) {
        $t = (int) $r['id'];
        try {
            $now = new DateTimeImmutable('now', new DateTimeZone($r['timezone'])); if ($now->format('G') < 8 || $now->format('G') >= 20) { continue; }
            $year = $now->format('Y'); $days = [$now->format('m-d')]; if ($days[0] === '02-28' && $now->format('L') === '0') { $days[] = '02-29'; } $in = implode(',', array_fill(0, count($days), '?'));
            foreach (q("SELECT c.id FROM customers c JOIN customer_individuals i ON i.tenant_id = c.tenant_id AND i.customer_id = c.id WHERE c.tenant_id = ? AND c.status = 'active' AND DATE_FORMAT(i.date_of_birth, '%m-%d') IN ($in) AND YEAR(i.date_of_birth) < ? ORDER BY c.id", [$t, ...$days, $year])->fetchAll(PDO::FETCH_COLUMN) as $c) { tell_customer($t, 'customer.birthday', (int) $c, [], "$c:$year"); $n++; }
            $sms = sms_route($t); $text = $sms === null ? null : one("SELECT id, body FROM message_templates WHERE tenant_id = ? AND event_code = 'staff.birthday' AND channel = 'sms' AND is_active = 1", [$t]);
            foreach (q("SELECT id, full_name, phone FROM users WHERE tenant_id = ? AND status = 'active' AND DATE_FORMAT(date_of_birth, '%m-%d') IN ($in) AND YEAR(date_of_birth) < ? ORDER BY id", [$t, ...$days, $year])->fetchAll() as $u) {
                if (one("SELECT id FROM notifications WHERE tenant_id = ? AND user_id = ? AND title = 'Happy birthday' AND created_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 90 DAY)", [$t, $u['id']]) === null) { q("INSERT INTO notifications (tenant_id, user_id, title, body) VALUES (?,?, 'Happy birthday', ?)", [$t, $u['id'], 'Best wishes from everyone at ' . $r['name'] . '.']); }
                if ($text !== null && (string) $u['phone'] !== '') { queue_message($t, 'sms', $u['phone'], null, fill_text($text['body'], ['name' => $u['full_name'], 'institution' => $r['name'], 'date' => $now->format(date_style())]), ['integration' => $sms['id'], 'template' => $text['id'], 'user' => (int) $u['id'], 'key' => "staff.birthday:sms:{$u['id']}:$year"]); } $n++;
            }
        } catch (Throwable $x) { if ($x->getCode() !== '42S22') { kudix_log('error', "Birthdays of tenant $t: " . get_class($x) . ': ' . $x->getMessage()); } } // staff have no date of birth before schema 1.2.0
    }
    return $n;
}
write_birthdays(); $started = gmdate('Y-m-d H:i:s'); [$mails, $lost] = send_institution_emails(20); if ($mails + $lost > 0) { echo "$mails email(s) to institutions, $lost not sent.\n"; }
[$done, $failed, $busy] = send_waiting(null, 30); if ($busy) { echo "Another run is in progress.\n"; exit(0); } $texts = "$done message(s) sent, $failed not sent.\n"; $done += $mails; $failed += $lost;
if ($done + $failed > 0) { q("INSERT INTO job_runs (job_name, status, started_at, finished_at, records_processed, message) VALUES (?, 'succeeded', ?, UTC_TIMESTAMP(), ?,?)", [KUDIX_JOB, $started, $done, $failed === 0 ? null : "$failed message(s) not sent yet"]); }
echo $texts;

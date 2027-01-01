<?php
declare(strict_types=1);
/**
 * KUDIX MICRO BANKING: jobs/cleanup.php
 * Daily job: removes technical records that are no longer needed. Run once a day from the command line.
 *
 *   php jobs/cleanup.php
 *
 * It never touches customers, accounts, transactions, journals, approvals, documents, messages or the audit log.
 */
const KUDIX_JOB = 'cleanup';
const KUDIX_IS_TENANT = false;

// KUDIX:BLOCK JOBCORE START
// Base for scheduled jobs and provider notices: configuration, PDO connection, log and audit. There is no signed-in person.

if (PHP_SAPI !== 'cli' && !defined('KUDIX_WEBHOOK')) { http_response_code(404); exit; } if (PHP_SAPI !== 'cli') { ini_set('display_errors', '0'); }
define('KUDIX_REQUEST_ID', bin2hex(random_bytes(8)));
define('KUDIX_PRIVATE_DIR', rtrim((string) (getenv('KUDIX_PRIVATE') ?: ($_SERVER['KUDIX_PRIVATE'] ?? dirname(__DIR__, 3) . '/kudix_private')), '/\\'));
error_reporting(E_ALL);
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

if ((int) q("SELECT GET_LOCK(CONCAT('kudix_cleanup_', MD5(DATABASE())), 0)")->fetchColumn() !== 1) { echo "Another run is in progress.\n"; exit(0); }
q('INSERT INTO job_runs (job_name, business_date, started_at) VALUES (?, ?, UTC_TIMESTAMP())', [KUDIX_JOB, (new DateTimeImmutable('now', new DateTimeZone('Africa/Accra')))->format('Y-m-d')]); $run = (int) $db->lastInsertId();
// What is removed => [table, condition, days it is kept].
$old = [
    'sign-in attempts' => ['login_attempts', 'created_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? DAY)', 90],
    'ended sessions' => ['auth_sessions', 'expires_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? DAY)', 90],
    'old password links' => ['auth_tokens', 'expires_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? DAY)', 30],
    'marks against sending a form twice' => ['idempotency_keys', "status <> 'processing' AND created_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? DAY)", 90],
    'provider notices' => ['webhook_events', "status IN ('processed','ignored','rejected') AND created_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? DAY)", 180],
];
$total = 0; $failed = null;
try {
    // Small steps, so that nobody at a counter has to wait for this.
    foreach ($old as $what => [$table, $where, $days]) { $n = 0; do { $x = q("DELETE FROM $table WHERE $where LIMIT 2000", [$days])->rowCount(); $n += $x; } while ($x === 2000); $total += $n; echo number_format($n) . " $what, older than $days days\n"; }
    $n = 0; $limit = gmdate('Y-m-d', time() - 90 * 86400); foreach (glob(KUDIX_PRIVATE_DIR . '/logs/kudix-*.log') ?: [] as $f) { if (preg_match('/kudix-(\d{4}-\d{2}-\d{2})\.log$/', $f, $m) && $m[1] < $limit && unlink($f)) { $n++; } } $total += $n; echo "$n log files, older than 90 days\n";
} catch (Throwable $x) { $failed = 'Stopped early; see the log'; kudix_log('error', get_class($x) . ': ' . $x->getMessage()); }
q('UPDATE job_runs SET status = ?, finished_at = UTC_TIMESTAMP(), records_processed = ?, message = ? WHERE id = ?', [$failed === null ? 'succeeded' : 'failed', $total, $failed, $run]);
q("SELECT RELEASE_LOCK(CONCAT('kudix_cleanup_', MD5(DATABASE())))");
echo $failed === null ? "Done.\n" : "$failed\n"; exit($failed === null ? 0 : 1);

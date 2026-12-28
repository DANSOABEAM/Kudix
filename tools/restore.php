<?php
/**
 * Checks a KUDIX backup, or restores it into a NEW, EMPTY database and a NEW folder (command line only).
 *
 *   php tools/restore.php --from=D:\kudix_backups\kudix-20260101-020000 --check
 *   php tools/restore.php --from=... --database=kudix_restored --admin-user=root --files-to=W:\xamp\kudix_restored
 *
 * It never writes over a database that holds tables, or over existing files. Once the result has been
 * checked, kudix.json is pointed to the restored database; see documentation/BACKUP_AND_RECOVERY.md.
 * --key=PATH names the backup key, --mysql=PATH the mysql program, --host and --port another server.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
const BACKUP_MARK = "KUDIXBK1";
$opt = getopt('', ['from:', 'check', 'database:', 'admin-user:', 'admin-password:', 'files-to:', 'key:', 'mysql:', 'host:', 'port:']); $private = rtrim(getenv('KUDIX_PRIVATE') ?: dirname(__DIR__, 3) . '/kudix_private', '/\\'); $t0 = microtime(true);
function stop(string $m): never { fwrite(STDERR, "\nSTOPPED: $m\n"); exit(1); }
$from = rtrim((string) ($opt['from'] ?? ''), '/\\'); if ($from === '' || !is_file("$from/manifest.json")) { stop('Name the folder of one backup with --from.'); }
$keyFile = $opt['key'] ?? "$private/backup.key"; $key = is_file($keyFile) ? base64_decode(trim((string) file_get_contents($keyFile)), true) : false; if ($key === false || strlen($key) !== 32) { stop("The backup key was not found in $keyFile. Name it with --key."); }
$json = (string) file_get_contents("$from/manifest.json"); if (!hash_equals(hash_hmac('sha256', $json, $key), trim((string) @file_get_contents("$from/manifest.sig")))) { stop('The list of contents was changed, or this is not the key of this backup.'); } $m = json_decode($json, true);
/** Reads the encrypted pieces in order and gives the plain data. A missing, moved or changed piece stops everything. */
$read = static function (string $file) use ($from, $key, $m): Generator {
    $path = "$from/$file"; if (!is_file($path) || filesize($path) !== $m['parts'][$file]['bytes'] || !hash_equals($m['parts'][$file]['sha256'], hash_file('sha256', $path))) { stop("$file is damaged or not complete."); }
    $f = fopen($path, 'rb'); if (fread($f, 8) !== BACKUP_MARK) { stop("$file is not a KUDIX backup."); } $id = fread($f, 16); $z = inflate_init(ZLIB_ENCODING_GZIP); $last = false;
    for ($n = 0; !$last; $n++) { $h = fread($f, 33); if (strlen((string) $h) !== 33) { stop("$file ends too early."); } $size = unpack('N', $h)[1]; $last = $h[4] === '1'; $x = $size > 0 ? stream_get_contents($f, $size) : ''; $p = openssl_decrypt((string) $x, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, substr($h, 5, 12), substr($h, 17, 16), $id . pack('J', $n) . $h[4]); if ($p === false) { stop("$file is damaged."); } $o = inflate_add($z, $p, $last ? ZLIB_FINISH : ZLIB_NO_FLUSH); if ($o === false) { stop("$file is damaged."); } if ($o !== '') { yield $o; } }
};
echo "Backup of {$m['made_at']}, database {$m['database']}, schema {$m['schema_version']}, {$m['uploaded_files']} uploaded files\n";
if (isset($opt['check'])) { $tail = ''; $n = 0; foreach ($read('database.sql.gz.enc') as $x) { $n += strlen($x); $tail = substr($tail . $x, -200); } if (!str_contains($tail, '-- Dump completed')) { stop('The database copy is not complete.'); } foreach ($read('files.tar.gz.enc') as $x) { $n += strlen($x); } echo 'The backup is whole and can be opened (' . number_format($n / 1048576, 1) . " MB). Nothing was restored.\n"; exit(0); }

$name = (string) ($opt['database'] ?? ''); $user = $opt['admin-user'] ?? null; $filesTo = rtrim((string) ($opt['files-to'] ?? ''), '/\\'); if (!preg_match('/^[A-Za-z0-9_]{1,64}$/', $name) || $user === null || $filesTo === '') { stop('Give --database (new and empty), --admin-user and --files-to (a new folder), or use --check.'); }
if (is_dir($filesTo) && count(scandir($filesTo)) > 2) { stop("$filesTo is not empty."); }
if (isset($opt['admin-password']) || in_array('--admin-password=', $argv, true)) { $password = (string) ($opt['admin-password'] ?? ''); } else { echo "Password of $user (visible as you type, Enter for none): "; $password = rtrim((string) fgets(STDIN), "\r\n"); }
$config = is_file("$private/kudix.json") ? json_decode((string) file_get_contents("$private/kudix.json"), true) : null; $host = $opt['host'] ?? $config['db']['host'] ?? '127.0.0.1'; $port = (int) ($opt['port'] ?? $config['db']['port'] ?? 3306);
$app = str_replace('\\', '/', dirname(__DIR__)); $mysql = $opt['mysql'] ?? null; if ($mysql === null) { foreach (['/usr/bin/mysql', '/usr/bin/mariadb', '/usr/local/bin/mysql', dirname($app, 2) . '/mysql/bin/mysql.exe', 'C:/xampp/mysql/bin/mysql.exe'] as $x) { if (is_file($x)) { $mysql = $x; break; } } } if ($mysql === null || !is_file($mysql)) { stop('The mysql program was not found. Name it with --mysql=PATH.'); }
try { $db = new PDO("mysql:host=$host;port=$port;charset=utf8mb4", $user, $password, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false]); } catch (PDOException $x) { stop('Could not connect: ' . $x->getMessage()); }
$s = $db->prepare('SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = ?'); $s->execute([$name]); if ((int) $s->fetchColumn() > 0) { stop("The database $name already holds tables. Choose a new name. Nothing was changed."); }
$db->exec("CREATE DATABASE IF NOT EXISTS `$name` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");

// The password goes to mysql in a file that only this account can read, never on the command line.
$cnf = tempnam(sys_get_temp_dir(), 'kdx'); chmod($cnf, 0600); file_put_contents($cnf, "[client]\nuser=\"" . addcslashes($user, '\\"') . "\"\npassword=\"" . addcslashes($password, '\\"') . "\"\n"); $err = tempnam(sys_get_temp_dir(), 'kdx'); register_shutdown_function(static function () use ($cnf, $err): void { @unlink($cnf); @unlink($err); });
echo "Restoring the database into $name ...\n"; $p = proc_open([$mysql, "--defaults-extra-file=$cnf", "--host=$host", "--port=$port", '--protocol=TCP', '--default-character-set=utf8mb4', '--max-allowed-packet=64M', $name], [0 => ['pipe', 'r'], 1 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'w'], 2 => ['file', $err, 'w']], $pipes); if (!is_resource($p)) { stop("$mysql could not be started."); }
foreach ($read('database.sql.gz.enc') as $x) { for ($o = 0; $o < strlen($x); $o += $w) { $w = @fwrite($pipes[0], substr($x, $o)); if ($w === false || $w === 0) { break 2; } } } fclose($pipes[0]); if (proc_close($p) !== 0) { stop('The database could not be restored: ' . trim((string) file_get_contents($err)) . "\n$name is not complete. Remove it before you try again."); }

echo "Restoring the uploaded files into $filesTo ...\n"; $buf = ''; $files = 0; $out = null; $left = 0; $pad = 0; if (!is_dir("$filesTo/uploads") && !mkdir("$filesTo/uploads", 0700, true)) { stop("$filesTo could not be made."); }
foreach ($read('files.tar.gz.enc') as $x) {
    $buf .= $x; while (true) {
        if ($left > 0) { if ($buf === '') { break; } $d = substr($buf, 0, $left); if (fwrite($out, $d) !== strlen($d)) { stop('The files could not be written. Is the disk full?'); } $left -= strlen($d); $buf = substr($buf, strlen($d)); if ($left > 0) { break; } fclose($out); }
        if ($pad > 0) { if (strlen($buf) < $pad) { break; } $buf = substr($buf, $pad); $pad = 0; } if (strlen($buf) < 512) { break; }
        $h = substr($buf, 0, 512); $buf = substr($buf, 512); if (trim($h, "\0") === '') { continue; } $rel = rtrim(substr($h, 345, 155), "\0"); $rel = ($rel === '' ? '' : "$rel/") . rtrim(substr($h, 0, 100), "\0"); if (!preg_match('~^uploads(/[A-Za-z0-9_.\-]+)+$~', $rel) || str_contains($rel, '..')) { stop("A file has a name that is not allowed: $rel"); }
        $left = (int) octdec(trim(substr($h, 124, 12), "\0 ")); $pad = (512 - $left % 512) % 512; $at = "$filesTo/$rel"; if (!is_dir(dirname($at))) { mkdir(dirname($at), 0700, true); } $out = fopen($at, 'xb'); if ($out === false) { stop("$at could not be written."); } $files++; if ($left === 0) { fclose($out); }
    }
}

// ------------------------------------------------------------ Is it all there, and do the books agree?
$db->exec("USE `$name`"); $one = static fn(string $sql): string => (string) $db->query($sql)->fetchColumn(); $bad = []; $say = static function (string $what, bool $ok) use (&$bad): void { echo ($ok ? '  OK    ' : '  WRONG ') . "$what\n"; if (!$ok) { $bad[] = $what; } };
$say('Tables: ' . $m['tables'], (int) $one('SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE()') === $m['tables']); $say('Protection of posted records: ' . $m['triggers'] . ' triggers', (int) $one('SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE()') === $m['triggers']); $say('Schema version ' . $m['schema_version'], $one('SELECT version FROM schema_versions ORDER BY id DESC LIMIT 1') === $m['schema_version']);
foreach ($m['rows_before'] as $t => $n) { $x = (int) $one("SELECT COUNT(*) FROM `$t`"); $say(ucfirst(str_replace('_', ' ', $t)) . ': ' . number_format($x), $x >= $n && $x <= $m['rows_after'][$t]); } $say('Uploaded files: ' . number_format($files), $files === $m['uploaded_files']);
$say('Every accounting entry balances', $one("SELECT COUNT(*) FROM (SELECT journal_entry_id FROM journal_lines GROUP BY tenant_id, journal_entry_id HAVING SUM(debit) <> SUM(credit)) x") === '0');
$say('Savings balances equal their transactions', $one("SELECT COUNT(*) FROM savings_accounts a WHERE a.ledger_balance <> (SELECT COALESCE(SUM(IF(x.direction = 'credit', x.amount, -x.amount)),0) FROM savings_transactions x WHERE x.tenant_id = a.tenant_id AND x.savings_account_id = a.id)") === '0');
$say('Loan principal equals the ledger', $one("SELECT COUNT(*) FROM loans l WHERE l.principal_outstanding <> (SELECT COALESCE(SUM(j.debit - j.credit),0) FROM journal_lines j WHERE j.tenant_id = l.tenant_id AND j.subledger_type = 'loan' AND j.subledger_id = l.id)") === '0');
$say('Cash equals the ledger', $one("SELECT COUNT(*) FROM cash_accounts s WHERE s.balance <> (SELECT COALESCE(SUM(l.debit - l.credit),0) FROM journal_lines l WHERE l.tenant_id = s.tenant_id AND l.subledger_type = 'cash_account' AND l.subledger_id = s.id)") === '0');
if ($bad !== []) { stop(count($bad) . ' check(s) failed. Do not use this copy.'); } echo "\nRestored and checked in " . number_format(microtime(true) - $t0, 0) . " seconds. The running system was not touched.\n";

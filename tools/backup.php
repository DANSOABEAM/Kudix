<?php
/**
 * Makes one encrypted backup of the database and the uploaded files (command line only).
 *
 *   php tools/backup.php --new-key                         once: makes the backup key
 *   php tools/backup.php --to=D:\kudix_backups             makes a backup
 *   php tools/backup.php --to=D:\kudix_backups --keep=30   and removes KUDIX backups older than 30 days
 *
 * Needs a database account that may only read, written in the private folder as backup.cnf:
 *   [client]
 *   user=kudix_backup
 *   password="..."
 * --dump=PATH names the mysqldump program if it is not found. Exit code 0 means the backup is whole.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
const BACKUP_MARK = "KUDIXBK1"; const BACKUP_PIECE = 1048576;
$opt = getopt('', ['to:', 'keep:', 'dump:', 'new-key']); $private = rtrim(getenv('KUDIX_PRIVATE') ?: dirname(__DIR__, 3) . '/kudix_private', '/\\'); $partial = null;
function stop(string $m): never { global $partial; if ($partial !== null && is_dir($partial)) { foreach (glob("$partial/*") as $f) { @unlink($f); } @rmdir($partial); } fwrite(STDERR, "\nSTOPPED: $m\nNo backup was made.\n"); exit(1); }

$keyFile = "$private/backup.key";
if (isset($opt['new-key'])) {
    if (!is_dir($private)) { stop('KUDIX is not set up yet. Run tools/setup.php first.'); } if (is_file($keyFile)) { stop('There is a backup key already. A new one would make older backups unreadable.'); }
    if (file_put_contents($keyFile, base64_encode(random_bytes(32)) . "\n") === false) { stop("Could not write $keyFile."); } @chmod($keyFile, 0600);
    echo "The backup key is in $keyFile\n\nCopy that file AND kudix.json to a safe place away from this computer and away from the backups.\nWithout backup.key no backup can be opened. Without kudix.json saved provider passwords cannot be read.\n"; exit(0);
}
$config = is_file("$private/kudix.json") ? json_decode((string) file_get_contents("$private/kudix.json"), true) : null; if (!is_array($config)) { stop('KUDIX is not set up yet. Run tools/setup.php first.'); }
$key = is_file($keyFile) ? base64_decode(trim((string) file_get_contents($keyFile)), true) : false; if ($key === false || strlen($key) !== 32) { stop('There is no backup key. Run this once with --new-key.'); }
if (!is_file("$private/backup.cnf")) { stop("$private/backup.cnf is missing. It names the database account that reads the backup; see documentation/BACKUP_AND_RECOVERY.md."); }
$to = $opt['to'] ?? null; if (!is_string($to) || $to === '') { stop('Say where the backup goes, for example --to=D:\\kudix_backups'); }
if (!is_dir($to) && !@mkdir($to, 0700, true)) { stop("The folder $to could not be made."); } $to = str_replace('\\', '/', (string) realpath($to)); $app = str_replace('\\', '/', (string) realpath(dirname(__DIR__)));
if (str_starts_with(strtolower("$to/"), strtolower("$app/")) || str_starts_with(strtolower("$to/"), strtolower(dirname($app) . '/'))) { stop('That folder is inside the web folder. Choose one that the web server cannot show.'); }
$keep = isset($opt['keep']) ? (int) $opt['keep'] : 0; if (isset($opt['keep']) && $keep < 7) { stop('--keep is a number of days, 7 or more.'); }
$dump = $opt['dump'] ?? null; if ($dump === null) { foreach (['/usr/bin/mysqldump', '/usr/bin/mariadb-dump', '/usr/local/bin/mysqldump', dirname($app, 2) . '/mysql/bin/mysqldump.exe', 'C:/xampp/mysql/bin/mysqldump.exe'] as $x) { if (is_file($x)) { $dump = $x; break; } } } if ($dump === null || !is_file($dump)) { stop('mysqldump was not found. Name it with --dump=PATH.'); }

$c = $config['db']; $cnf = parse_ini_file("$private/backup.cnf", true, INI_SCANNER_RAW)['client'] ?? []; $clean = static fn(string $v): string => preg_match('/^"(.*)"$/s', $v, $m) ? stripslashes($m[1]) : $v;
try { $db = new PDO("mysql:host={$c['host']};port=" . (int) ($c['port'] ?? 3306) . ";dbname={$c['name']};charset=utf8mb4", $clean($cnf['user'] ?? ''), $clean($cnf['password'] ?? ''), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false]); } catch (PDOException $x) { stop('The backup account could not connect: ' . $x->getMessage()); }
$one = static fn(string $sql): string => (string) $db->query($sql)->fetchColumn();
// These records are only ever added to, so the copy must hold a number between the counts before and after.
$counts = static function () use ($one): array { $r = []; foreach (['tenants', 'customers', 'journal_entries', 'journal_lines', 'savings_transactions', 'loan_repayments', 'susu_collections', 'cash_transactions', 'audit_logs'] as $t) { $r[$t] = (int) $one("SELECT COUNT(*) FROM $t"); } return $r; };
$version = (string) shell_exec(escapeshellarg($dump) . ' --version'); $isMaria = stripos($version, 'mariadb') !== false; if ($version === '') { stop("$dump could not be started."); }

$name = 'kudix-' . gmdate('Ymd-His'); $final = "$to/$name"; $partial = "$to/$name.unfinished"; if (is_dir($final) || !@mkdir($partial, 0700)) { stop("$partial could not be made."); }
/** Writes a file of encrypted pieces. Each piece knows its place, and the last one is marked, so nothing can be cut off or moved. */
$writer = static function (string $path) use ($key): array {
    $f = fopen($path, 'wb'); if ($f === false) { stop("Could not write $path."); } $id = random_bytes(16); fwrite($f, BACKUP_MARK . $id); $n = 0; $z = deflate_init(ZLIB_ENCODING_GZIP, ['level' => 6]); $wait = '';
    $put = static function (string $piece, bool $last) use ($f, $id, $key, &$n, $path): void { $iv = random_bytes(12); $tag = ''; $x = openssl_encrypt($piece, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $id . pack('J', $n++) . ($last ? '1' : '0')); $out = pack('N', strlen($x)) . ($last ? '1' : '0') . $iv . $tag . $x; if (fwrite($f, $out) !== strlen($out)) { stop("Could not write $path. Is the disk full?"); } };
    return [static function (string $data) use ($z, &$wait, $put): void { $wait .= deflate_add($z, $data, ZLIB_NO_FLUSH); while (strlen($wait) > BACKUP_PIECE) { $put(substr($wait, 0, BACKUP_PIECE), false); $wait = substr($wait, BACKUP_PIECE); } },
        static function () use ($z, &$wait, $put, $f): void { $wait .= deflate_add($z, '', ZLIB_FINISH); while (strlen($wait) > BACKUP_PIECE) { $put(substr($wait, 0, BACKUP_PIECE), false); $wait = substr($wait, BACKUP_PIECE); } $put($wait, true); fflush($f); fclose($f); }];
};

// ------------------------------------------------------------ Database
$before = $counts(); $tables = (int) $one('SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE()'); $triggers = (int) $one('SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE()');
if ($triggers === 0) { stop('The backup account cannot see the triggers that protect posted records. Give it the TRIGGER privilege.'); }
$args = [$dump, "--defaults-extra-file=$private/backup.cnf", '--host=' . $c['host'], '--port=' . (int) ($c['port'] ?? 3306), '--protocol=TCP', '--single-transaction', '--quick', '--triggers', '--no-tablespaces', '--hex-blob', '--skip-lock-tables', '--default-character-set=utf8mb4']; if (!$isMaria) { array_push($args, '--column-statistics=0', '--set-gtid-purged=OFF'); } $args[] = $c['name'];
$err = "$partial/errors.txt"; $p = proc_open($args, [0 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', $err, 'w']], $pipes); if (!is_resource($p)) { stop("$dump could not be started."); }
[$add, $end] = $writer("$partial/database.sql.gz.enc"); $tail = ''; $first = true; $start = true;
while (($l = fgets($pipes[1], BACKUP_PIECE)) !== false) {
    if ($first && str_starts_with($l, '/*!999999')) { $first = false; continue; } $first = false;
    // A trigger belongs to the account that imports it, so that the backup also works on another server.
    if ($start && str_starts_with($l, '/*!50003 CREATE')) { $l = preg_replace('~/\*!50017 DEFINER=\S+?\*/ ?~', '', $l); } $start = str_ends_with($l, "\n"); $add($l); $tail = substr($tail . $l, -200);
}
fclose($pipes[1]); $code = proc_close($p); $end(); $said = trim((string) file_get_contents($err)); unlink($err); if ($code !== 0) { stop("mysqldump failed: $said"); } if (!str_contains($tail, '-- Dump completed')) { stop('mysqldump stopped before the end.'); }
$after = $counts();

// ------------------------------------------------------------ Uploaded files, in the common tar form
$files = 0; $bytes = 0; [$add, $end] = $writer("$partial/files.tar.gz.enc");
if (is_dir("$private/uploads")) {
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator("$private/uploads", FilesystemIterator::SKIP_DOTS)) as $f) {
        if (!$f->isFile() || $f->isLink()) { continue; } $rel = 'uploads/' . str_replace('\\', '/', substr($f->getPathname(), strlen("$private/uploads/"))); $size = $f->getSize(); $dir = ''; $base = $rel; if (strlen($rel) > 100) { $cut = strpos($rel, '/', strlen($rel) - 101); $dir = substr($rel, 0, (int) $cut); $base = substr($rel, (int) $cut + 1); if ($cut === false || strlen($dir) > 155) { stop("The file name is too long: $rel"); } }
        $h = pack('a100a8a8a8a12a12', $base, '0000600', '0000000', '0000000', sprintf('%011o', $size), sprintf('%011o', $f->getMTime())) . '        ' . pack('a1a100a6a2a32a32a8a8a155a12', '0', '', "ustar\0", '00', '', '', '', '', $dir, ''); $h = substr_replace($h, sprintf("%06o\0 ", array_sum(array_map('ord', str_split($h)))), 148, 8); $add($h);
        $in = fopen($f->getPathname(), 'rb'); $left = $size; while ($left > 0) { $x = fread($in, min(BACKUP_PIECE, $left)); if ($x === false || $x === '') { stop("Could not read $rel."); } $left -= strlen($x); $add($x); } fclose($in); if ($size % 512 > 0) { $add(str_repeat("\0", 512 - $size % 512)); } $files++; $bytes += $size;
    }
}
$add(str_repeat("\0", 1024)); $end();

// ------------------------------------------------------------ What this backup holds
$sum = []; foreach (['database.sql.gz.enc', 'files.tar.gz.enc'] as $x) { $sum[$x] = ['bytes' => filesize("$partial/$x"), 'sha256' => hash_file('sha256', "$partial/$x")]; }
$m = ['made_at' => gmdate('Y-m-d\TH:i:s\Z'), 'database' => $c['name'], 'schema_version' => $one('SELECT version FROM schema_versions ORDER BY id DESC LIMIT 1'), 'server' => $one('SELECT VERSION()'), 'tables' => $tables, 'triggers' => $triggers, 'rows_before' => $before, 'rows_after' => $after, 'uploaded_files' => $files, 'uploaded_bytes' => $bytes, 'parts' => $sum]; $json = json_encode($m, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
if (file_put_contents("$partial/manifest.json", $json) === false || file_put_contents("$partial/manifest.sig", hash_hmac('sha256', $json, $key)) === false || !rename($partial, $final)) { stop('The backup could not be finished.'); } $partial = null;
@file_put_contents("$private/last_backup.json", json_encode(['made_at' => $m['made_at'], 'folder' => $final, 'bytes' => array_sum(array_column($sum, 'bytes'))], JSON_UNESCAPED_SLASHES)); // Shown under System health.
echo "Backup made: $final\n  Database " . number_format($sum['database.sql.gz.enc']['bytes'] / 1048576, 1) . " MB, $files uploaded files\n";

if ($keep > 0) {
    $old = []; foreach (scandir($to) as $x) { if (preg_match('/^kudix-(\d{8})-(\d{6})$/', $x, $d) && is_file("$to/$x/manifest.json")) { $old[$x] = DateTimeImmutable::createFromFormat('YmdHis', $d[1] . $d[2], new DateTimeZone('UTC'))->getTimestamp(); } } arsort($old);
    foreach (array_slice($old, 3, null, true) as $x => $at) { if ($at < time() - $keep * 86400) { foreach (['database.sql.gz.enc', 'files.tar.gz.enc', 'manifest.json', 'manifest.sig'] as $f) { @unlink("$to/$x/$f"); } @rmdir("$to/$x"); echo "Removed the old backup $x\n"; } }
}

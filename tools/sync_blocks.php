<?php
/**
 * Keeps the repeated code in every page identical (command line only).
 *   php tools/sync_blocks.php           check; fails if any copy differs
 *   php tools/sync_blocks.php --write   copy tools/blocks/*.php into every page
 * Pages never load these files. Each page carries its own full copy.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$write = in_array('--write', $argv, true); $root = dirname(__DIR__); $bad = 0; $count = 0;
foreach (['super_admin', 'tenant', 'customer_portal', 'webhooks', 'jobs'] as $dir) {
    foreach (glob("$root/$dir/*.php") ?: [] as $file) {
        if (basename($file) === 'index.php') { continue; } // only sends the visitor to the sign-in page
        $src = str_replace("\r\n", "\n", (string) file_get_contents($file)); $name = "$dir/" . basename($file);
        $new = preg_replace_callback('~^// KUDIX:BLOCK (\w+) START\n(.*?)^// KUDIX:BLOCK \1 END$~ms', function (array $m) use (&$bad, &$count, $write, $name): string {
            $path = __DIR__ . "/blocks/$m[1].php"; $count++;
            if (!is_file($path)) { echo "UNKNOWN  $name: $m[1]\n"; $bad++; return $m[0]; }
            $body = rtrim(str_replace("\r\n", "\n", (string) file_get_contents($path))) . "\n";
            if ($m[2] !== $body) { echo ($write ? 'UPDATED  ' : 'DIFFERS  ') . "$name: $m[1]\n"; if (!$write) { $bad++; } }
            return "// KUDIX:BLOCK $m[1] START\n{$body}// KUDIX:BLOCK $m[1] END";
        }, $src);
        if ($new === null) { echo "ERROR    $name\n"; $bad++; continue; }
        $base = in_array($dir, ['jobs', 'webhooks'], true) ? 'JOBCORE' : 'CORE';
        if (!str_contains($new, "// KUDIX:BLOCK $base START")) { echo "MISSING  $name: $base\n"; $bad++; }
        if ($write && $new !== $src) { file_put_contents($file, $new); }
    }
}
echo "$count block copies checked, $bad problem(s)\n";
exit($bad ? 1 : 0);

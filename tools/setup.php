<?php
/**
 * KUDIX setup (command line only).
 *   php tools/setup.php                       create private configuration and the first Super Admin
 *   php tools/setup.php --new-link EMAIL      issue a new password link for a platform administrator
 * Options for unattended use: --host --port --name --user --password --url --env --admin-name --admin-email
 * The private folder is KUDIX_PRIVATE, or kudix_private beside htdocs.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$opt = getopt('', ['host:', 'port:', 'name:', 'user:', 'password:', 'url:', 'env:', 'admin-name:', 'admin-email:', 'new-link:']);
$dir = rtrim(getenv('KUDIX_PRIVATE') ?: dirname(__DIR__, 3) . '/kudix_private', '/\\');
$file = "$dir/kudix.json";
function ask(string $key, string $label, string $default = ''): string
{
    global $opt;
    if (isset($opt[$key])) { return (string) $opt[$key]; }
    echo $label . ($default !== '' ? " [$default]" : '') . ': ';
    $v = trim((string) fgets(STDIN));
    return $v !== '' ? $v : $default;
}
function stop(string $m): never { fwrite(STDERR, "\nSTOPPED: $m\n"); exit(1); }

if (is_file($file)) {
    $config = json_decode((string) file_get_contents($file), true);
    if (!is_array($config)) { stop("$file is damaged. Restore it from a backup; the encryption key inside cannot be recreated."); }
    echo "Using the existing configuration in $file\n";
} else {
    if (isset($opt['new-link'])) { stop('KUDIX has not been set up yet.'); }
    echo "KUDIX setup. Press Enter to accept a value in brackets.\n\n";
    $config = ['environment' => ask('env', 'Environment (development or production)', 'development'), 'app_url' => ask('url', 'KUDIX address', 'http://localhost/kudix'), 'app_key' => base64_encode(random_bytes(32)),
        'db' => ['host' => ask('host', 'Database host', '127.0.0.1'), 'port' => (int) ask('port', 'Database port', '3306'), 'name' => ask('name', 'Database name', 'kudix'), 'user' => ask('user', 'Database user', 'kudix_app'), 'password' => ask('password', 'Database password (visible as you type)')]];
    if (!in_array($config['environment'], ['development', 'production'], true)) { stop('Environment must be development or production.'); }
    if (!filter_var($config['app_url'], FILTER_VALIDATE_URL)) { stop('The KUDIX address is not valid.'); }
    if ($config['environment'] === 'production' && !str_starts_with($config['app_url'], 'https://')) { stop('Production needs an https:// address.'); }
    if ($config['db']['user'] === 'root') { if ($config['environment'] === 'production') { stop('Production cannot use the root database user.'); } echo "WARNING: root is for testing only. Use a limited user before real use.\n"; }
}
try {
    $c = $config['db'];
    $db = new PDO("mysql:host={$c['host']};port={$c['port']};dbname={$c['name']};charset=utf8mb4", $c['user'], $c['password'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $db->exec("SET time_zone = '+00:00'");
    $version = $db->query('SELECT version FROM schema_versions ORDER BY id DESC LIMIT 1')->fetchColumn();
} catch (PDOException $x) { stop('Could not read the KUDIX database. Check the details and that database.sql was imported. ' . $x->getMessage()); }
echo "Connected. Schema version $version.\n";
if (!is_file($file)) {
    foreach (['', '/logs', '/uploads', '/sessions', '/outbox'] as $s) { if (!is_dir($dir . $s) && !mkdir($dir . $s, 0700, true)) { stop("Could not create $dir$s"); } }
    if (file_put_contents($file, json_encode($config, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)) === false) { stop("Could not write $file"); }
    @chmod($file, 0600);
    echo "Private configuration saved to $file\n";
}

$db->beginTransaction();
if (isset($opt['new-link'])) {
    $s = $db->prepare("SELECT id, full_name, status FROM platform_admins WHERE email = ? FOR UPDATE"); $s->execute([$opt['new-link']]); $admin = $s->fetch();
    if (!$admin || !in_array($admin['status'], ['invited', 'active'], true)) { stop('No active or invited administrator has that email address.'); }
} else {
    if ((int) $db->query("SELECT COUNT(*) FROM platform_admins")->fetchColumn() > 0) { echo "A platform administrator already exists. Use --new-link EMAIL if a password link is needed.\n"; exit(0); }
    $name = ask('admin-name', 'Super Admin full name'); $email = ask('admin-email', 'Super Admin email address');
    if ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) { stop('A name and a valid email address are required.'); }
    $s = $db->prepare("INSERT INTO platform_admins (platform_role_id, full_name, email) SELECT id, ?, ? FROM platform_roles WHERE code = 'super_admin'"); $s->execute([$name, $email]);
    $admin = ['id' => (int) $db->lastInsertId(), 'full_name' => $name, 'status' => 'invited'];
}
$token = bin2hex(random_bytes(32));
$db->prepare("UPDATE auth_tokens SET used_at = UTC_TIMESTAMP() WHERE account_type = 'platform_admin' AND account_id = ? AND used_at IS NULL")->execute([$admin['id']]);
$db->prepare("INSERT INTO auth_tokens (token_hash, purpose, account_type, account_id, expires_at) VALUES (?, ?, 'platform_admin', ?, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 60 MINUTE))")->execute([hash('sha256', $token), $admin['status'] === 'invited' ? 'invitation' : 'password_reset', $admin['id']]);
$db->prepare("INSERT INTO audit_logs (actor_type, actor_name, action, target_type, target_id, result) VALUES ('system', 'Setup tool', 'platform_admin.link_issued', 'platform_admin', ?, 'success')")->execute([$admin['id']]);
$db->commit();
echo "\nOpen this link within 60 minutes to choose a password. It works once:\n\n" . rtrim($config['app_url'], '/') . "/super_admin/reset_password.php?token=$token\n\n";

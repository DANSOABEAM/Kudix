<?php
/**
 * KUDIX Phase 3 security test (command line only). Uses the real pages over HTTP.
 *
 *   php -d extension=gd tests/auth_test.php
 *
 * Needs a freshly imported database whose name ends in "_test". Test rows are kept there,
 * because audit records cannot be deleted. It never uses the live configuration.
 * Settings: KUDIX_TEST_HOST, KUDIX_TEST_PORT, KUDIX_TEST_NAME, KUDIX_TEST_USER, KUDIX_TEST_PASS.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$c = ['host' => getenv('KUDIX_TEST_HOST') ?: '127.0.0.1', 'port' => getenv('KUDIX_TEST_PORT') ?: '3306', 'name' => getenv('KUDIX_TEST_NAME') ?: 'kudix_web_test', 'user' => getenv('KUDIX_TEST_USER') ?: 'root', 'pass' => getenv('KUDIX_TEST_PASS') ?: ''];
if (!str_ends_with($c['name'], '_test')) { fwrite(STDERR, "Refusing to run: the database name must end in _test.\n"); exit(2); }
$db = new PDO("mysql:host={$c['host']};port={$c['port']};dbname={$c['name']};charset=utf8mb4", $c['user'], $c['pass'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
$db->exec("SET time_zone = '+00:00'");
if ((int) $db->query('SELECT (SELECT COUNT(*) FROM platform_admins) + (SELECT COUNT(*) FROM tenants)')->fetchColumn() > 0) { fwrite(STDERR, "Refusing to run: import database.sql into a new, empty test database first.\n"); exit(2); }

require __DIR__ . '/support.php'; require __DIR__ . '/roles.php';

$root = dirname(__DIR__); $dir = sys_get_temp_dir() . '/kudix_auth_test_' . bin2hex(random_bytes(4)); mkdir($dir); $server = null;
try {
    // ------------------------------------------------------------ Setup tool and server
    putenv("KUDIX_PRIVATE=$dir");
    $probe = stream_socket_server('tcp://127.0.0.1:0'); $port = (int) substr(strrchr(stream_socket_get_name($probe, false), ':'), 1); fclose($probe);
    $url = "http://127.0.0.1:$port"; $php = PHP_BINARY;
    $server = proc_open([$php, '-d', 'extension=gd', '-S', "127.0.0.1:$port", '-t', $root], [['pipe', 'r'], ['file', "$dir/server.txt", 'w'], ['file', "$dir/server.txt", 'a']], $pipes);
    for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) { usleep(100000); }
    $b = new Browser($url);
    check('Unconfigured system shows a safe setup message', $b->get('/tenant/login.php')->status === 503 && !$b->has($dir));
    $cmd = [$php, "$root/tools/setup.php", '--env', 'development', '--url', $url, '--host', $c['host'], '--port', $c['port'], '--name', $c['name'], '--user', $c['user'], '--password', $c['pass'], '--admin-name', 'Ama Test', '--admin-email', 'root.admin@example.invalid'];
    $setup = static function (array $cmd): string { $p = proc_open($cmd, [['pipe', 'r'], ['pipe', 'w'], ['redirect', 1]], $x); fclose($x[0]); $o = stream_get_contents($x[1]); proc_close($p); return $o; };
    $out = $setup($cmd);
    check('Setup creates one Super Admin with no password', preg_match('/token=([a-f0-9]{64})/', $out, $m) === 1 && value('SELECT password_hash IS NULL FROM platform_admins') == 1, $out);
    $token = $m[1] ?? '';
    check('Only the hash of the link is stored', value('SELECT COUNT(*) FROM auth_tokens WHERE token_hash = ?', [hash('sha256', $token)]) == 1);
    check('Setup will not create a second first administrator', str_contains($setup($cmd), 'already exists') && value('SELECT COUNT(*) FROM platform_admins') == 1);

    // ------------------------------------------------------------ Invitation and platform sign-in
    $sa = new Browser($url); $page = "/super_admin/reset_password.php?token=$token"; $strong = 'Copper-river-lantern-58';
    check('Invitation opens', $sa->get($page)->has('Choose your password'));
    foreach (['Short password' => 'Tiny-58', 'Common password' => 'Password123456', 'Password containing the email name' => 'x-root.admin-9421'] as $label => $weak) { $sa->post($page, ['token' => $token, 'password' => $weak, 'repeat' => $weak]); check("$label is refused", $sa->has('alert-danger') && value('SELECT password_hash IS NULL FROM platform_admins') == 1); }
    check('Strong password is accepted', $sa->post($page, ['token' => $token, 'password' => $strong, 'repeat' => $strong])->place === 'login.php');
    check('Invitation cannot be used twice', $sa->get($page)->has('no longer works'));
    check('Password is stored as a hash', password_verify($strong, (string) value('SELECT password_hash FROM platform_admins')));
    check('Protected page needs sign-in', $sa->get('/super_admin/dashboard.php')->place === 'login.php');
    $sa->post('/super_admin/login.php', ['step' => 'password', 'username' => 'root.admin@example.invalid', 'password' => 'wrong']); $wrong = $sa->body;
    $sa->post('/super_admin/login.php', ['step' => 'password', 'username' => 'nobody@example.invalid', 'password' => 'wrong']);
    $alert = static fn(string $h) => preg_match('/<div class="alert alert-danger".*?<\/div>/s', $h, $m) ? $m[0] : 'none';
    check('Wrong password and unknown account look the same', $alert($wrong) !== 'none' && $alert($wrong) === $alert($sa->body));
    $before = $sa->cookie();
    check('Correct sign-in opens the dashboard', $sa->post('/super_admin/login.php', ['step' => 'password', 'username' => 'root.admin@example.invalid', 'password' => $strong])->place === 'dashboard.php');
    check('Session ID changes at sign-in', $before !== '' && $sa->cookie() !== $before);
    check('Cookie is HttpOnly and SameSite', preg_match('/Set-Cookie: KUDIX_PLATFORM=.*HttpOnly.*SameSite=Lax/i', $sa->head) === 1, $sa->head);
    $sa->get('/super_admin/dashboard.php');
    check('Dashboard loads', $sa->status === 200 && $sa->has('Super Admin'));
    check('Security headers are sent', str_contains($sa->head, "default-src 'none'") && str_contains($sa->head, 'nosniff') && str_contains($sa->head, 'no-store') && !preg_match('/^X-Powered-By/mi', $sa->head), $sa->head);
    check('Request without a CSRF token is refused', $sa->raw('/super_admin/security.php', ['action' => 'end_others'])->status === 419);
    check('Sign-out by link does nothing', $sa->get('/super_admin/logout.php')->place === 'dashboard.php' && $sa->get('/super_admin/dashboard.php')->status === 200);

    // ------------------------------------------------------------ Two tenants
    $hash = password_hash($strong, PASSWORD_DEFAULT); $t = []; wide_roles();
    foreach (['A' => '<b>Alpha</b> Savings', 'B' => 'Beta Finance'] as $x => $name) {
        $id = add('tenants', ['code' => "TST$x", 'name' => $name, 'email' => 'x@example.invalid', 'phone' => '0', 'country_code' => 'GH', 'status' => 'active']); $f = ['tenant_id' => $id];
        add('tenant_settings', $f + ['currency' => 'GHS', 'timezone' => 'Africa/Accra', 'locale' => 'en-GH', 'date_format' => 'd/m/Y', 'business_date' => '2026-01-01']);
        $b1 = add('branches', $f + ['code' => 'HQ', 'name' => 'HQ']); $b2 = add('branches', $f + ['code' => 'B2', 'name' => 'B2']); $u = [];
        foreach (['tenant_admin' => 'tenant', 'teller' => 'own', 'branch_manager' => 'branch', 'auditor' => 'tenant'] as $role => $scope) {
            $r = add('roles', $f + ['code' => $role, 'name' => $role]);
            run('INSERT INTO role_permissions (tenant_id, role_id, permission_id) SELECT ?, ?, p.permission_id FROM role_template_permissions p JOIN role_templates x ON x.id = p.role_template_id WHERE x.code = ?', [$id, $r, $role]);
            $u[$role] = add('users', $f + ['username' => $role, 'full_name' => "$x $role", 'email' => "$role.$x@example.invalid", 'password_hash' => $hash, 'status' => 'active', 'must_change_password' => 0, 'password_changed_at' => gmdate('Y-m-d H:i:s')]);
            add('user_roles', $f + ['user_id' => $u[$role], 'role_id' => $r, 'data_scope' => $scope]);
        }
        add('user_branches', $f + ['user_id' => $u['branch_manager'], 'branch_id' => $b1]);
        $docs = [];
        foreach ([$b1, $b2] as $i => $br) {
            $cust = add('customers', $f + ['branch_id' => $br, 'customer_number' => "C$i", 'display_name' => 'Test', 'joined_on' => '2026-01-01']);
            $pdf = "%PDF-1.4\n% tenant $x document $i\n%%EOF"; $path = "t$id/kyc/doc$i.pdf"; @mkdir("$dir/uploads/t$id/kyc", 0700, true); file_put_contents("$dir/uploads/$path", $pdf);
            $docs[] = add('customer_documents', $f + ['customer_id' => $cust, 'document_type' => 'id', 'storage_path' => $path, 'original_name' => 'id.pdf', 'mime_type' => 'application/pdf', 'size_bytes' => strlen($pdf), 'sha256' => hash('sha256', $pdf)]);
        }
        add('audit_logs', $f + ['actor_type' => 'system', 'actor_name' => "=SECRET-$x", 'action' => 'test.marker']);
        $t[$x] = compact('id', 'u', 'docs');
    }
    $login = static function (string $code, string $user, ?Browser $b = null) use ($url, $strong): Browser { $b ??= new Browser($url); return $b->post('/tenant/login.php', ['step' => 'password', 'code' => $code, 'username' => $user, 'password' => $strong]); };
    $admin = $login('tsta', 'tenant_admin');
    check('Tenant sign-in works', $admin->place === 'dashboard.php');
    check('Institution name is escaped on the page', $admin->get('/tenant/dashboard.php')->has('&lt;b&gt;Alpha') && !$admin->has('<b>Alpha'));
    check('Unknown institution code is refused', $login('NOPE', 'tenant_admin')->place === '');

    // ------------------------------------------------------------ Isolation and permissions
    check('A tenant session cannot open the platform', (new Browser($url))->get('/super_admin/dashboard.php', ['Cookie: KUDIX_PLATFORM=' . $admin->cookie()])->place === 'login.php');
    check('A platform session cannot open a tenant', (new Browser($url))->get('/tenant/dashboard.php', ['Cookie: KUDIX_TENANT=' . $sa->cookie()])->place === 'login.php');
    $admin->get("/tenant/audit_logs.php?tenant_id={$t['B']['id']}&action=test.marker");
    check('Audit log shows own tenant only, whatever the URL says', $admin->has('SECRET-A') && !$admin->has('SECRET-B'));
    check('Platform audit log does not show tenant events', !$sa->get('/super_admin/audit_logs.php?action=test.marker')->has('SECRET-'));
    $teller = $login('TSTA', 'teller');
    check('Teller cannot open the audit log', $teller->get('/tenant/audit_logs.php')->status === 403);
    check('The refusal is recorded', value("SELECT COUNT(*) FROM audit_logs WHERE action = 'access.denied' AND actor_id = ? AND target_id = 'audit.view'", [$t['A']['u']['teller']]) == 1);
    check('The menu hides pages the role cannot use', !$teller->get('/tenant/dashboard.php')->has('audit_logs.php'));

    // ------------------------------------------------------------ Private files
    $aud = $login('TSTA', 'auditor'); $doc = '/tenant/download.php?type=customer_document&id=';
    check('Permitted document downloads', $aud->get($doc . $t['A']['docs'][0])->status === 200 && $aud->has('tenant A document 0'));
    check('Another tenant\'s document is not found', $aud->get($doc . $t['B']['docs'][0])->status === 404 && !$aud->has('tenant B'));
    check('Teller cannot download a KYC document', $teller->get($doc . $t['A']['docs'][0])->status === 403);
    $bm = $login('TSTA', 'branch_manager');
    check('Branch manager can open own branch\'s document', $bm->get($doc . $t['A']['docs'][0])->status === 200);
    check('Branch manager cannot open another branch\'s document', $bm->get($doc . $t['A']['docs'][1])->status === 404);
    run('UPDATE customer_documents SET storage_path = ? WHERE id = ?', ["t{$t['A']['id']}/../t{$t['B']['id']}/kyc/doc1.pdf", $t['A']['docs'][1]]);
    check('A tampered path cannot leave the tenant folder', $aud->get($doc . $t['A']['docs'][1])->status === 404);
    file_put_contents("$dir/uploads/t{$t['A']['id']}/kyc/doc0.pdf", "%PDF-1.4\nchanged\n%%EOF");
    check('A file changed on disk is not served', $aud->get($doc . $t['A']['docs'][0])->status === 500 && !$aud->has('changed'));

    // ------------------------------------------------------------ Export
    $aud->post('/tenant/audit_logs.php?action=test.marker', []);
    check('Export contains filters and tenant', $aud->isExcel() && $aud->has('Action: test.marker') && $aud->has('Alpha'));
    check('Export holds formulas as plain text, and nothing of another institution', $aud->has('=SECRET-A') && !str_contains($aud->sheet(true), '<f>') && !$aud->has('SECRET-B'));
    check('Export is logged', value('SELECT COUNT(*) FROM export_logs WHERE tenant_id = ?', [$t['A']['id']]) == 1);
    check('Export needs its own permission', $bm->get('/tenant/audit_logs.php')->status === 403);

    // ------------------------------------------------------------ Lockout and account state
    for ($i = 0; $i < 5; $i++) { (new Browser($url))->post('/tenant/login.php', ['step' => 'password', 'code' => 'TSTB', 'username' => 'teller', 'password' => "bad$i"]); }
    check('Five failures lock the account', value('SELECT locked_until > UTC_TIMESTAMP() FROM users WHERE id = ?', [$t['B']['u']['teller']]) == 1);
    check('Correct password is refused while locked', $login('TSTB', 'teller')->place === '');
    check('Same username in another tenant is unaffected', $login('TSTA', 'teller')->place === 'dashboard.php');
    run('UPDATE users SET locked_until = DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 SECOND) WHERE id = ?', [$t['B']['u']['teller']]);
    check('Access returns after the lock ends', $login('TSTB', 'teller')->place === 'dashboard.php');
    $bAdmin = $login('TSTB', 'tenant_admin'); run("UPDATE tenants SET status = 'suspended' WHERE id = ?", [$t['B']['id']]);
    check('Suspending a tenant ends its sessions at once', $bAdmin->get('/tenant/dashboard.php')->place === 'login.php');
    check('Suspended tenant cannot sign in', $login('TSTB', 'tenant_admin')->has('access is not active'));
    run("UPDATE users SET status = 'suspended' WHERE id = ?", [$t['A']['u']['branch_manager']]);
    check('Suspending a person ends their session at once', $bm->get('/tenant/dashboard.php')->place === 'login.php');
    run("UPDATE auth_sessions SET last_seen_at = DATE_SUB(UTC_TIMESTAMP(), INTERVAL 31 MINUTE) WHERE account_type = 'tenant_user' AND account_id = ?", [$t['A']['u']['auditor']]);
    check('Idle session ends', $aud->get('/tenant/dashboard.php')->place === 'login.php');
    run('UPDATE users SET must_change_password = 1 WHERE id = ?', [$t['A']['u']['teller']]);
    check('Required password change cannot be skipped', $teller->get('/tenant/dashboard.php')->place === 'security.php');
    run('UPDATE users SET must_change_password = 0 WHERE id = ?', [$t['A']['u']['teller']]);

    // ------------------------------------------------------------ Two-factor sign-in
    $decode = static function (string $s): string { $bits = ''; foreach (str_split($s) as $ch) { $bits .= str_pad(decbin(strpos('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', $ch)), 5, '0', STR_PAD_LEFT); } return implode('', array_map(static fn($x) => chr(bindec($x)), str_split(substr($bits, 0, intdiv(strlen($bits), 8) * 8), 8))); };
    $otp = static function (string $k, int $shift = 0): string { $h = hash_hmac('sha1', pack('J', intdiv(time(), 30) + $shift), $k, true); $o = ord($h[19]) & 15; return str_pad((string) ((unpack('N', substr($h, $o, 4))[1] & 0x7FFFFFFF) % 1000000), 6, '0', STR_PAD_LEFT); };
    check('Two-factor setup needs the password', !$admin->post('/tenant/security.php', ['action' => '2fa_start', 'current' => 'wrong'])->get('/tenant/security.php')->has('class="secret"'));
    $admin->post('/tenant/security.php', ['action' => '2fa_start', 'current' => $strong]); $admin->get('/tenant/security.php'); preg_match('/class="secret">([A-Z2-7 ]+)</', $admin->body, $m); $key = $decode(str_replace(' ', '', $m[1] ?? 'A'));
    $used = $otp($key, -1); $admin->post('/tenant/security.php', ['action' => '2fa_confirm', 'otp' => $used]); $admin->get('/tenant/security.php'); preg_match_all('/<li>((?:[A-Z2-7]{4}-){3}[A-Z2-7]{4})</', $admin->body, $m); $recovery = $m[1];
    check('Two-factor turns on and gives 8 recovery codes', count($recovery) === 8);
    check('Recovery codes are shown once', !$admin->get('/tenant/security.php')->has($recovery[0] ?? 'x'));
    $row = $db->query('SELECT secret_encrypted, recovery_hashes FROM auth_two_factor')->fetch();
    check('Secret and recovery codes are not stored in plain form', !str_contains(implode($row), $key) && !str_contains(implode($row), str_replace('-', '', $recovery[0] ?? 'x')));
    $n = $login('TSTA', 'tenant_admin');
    check('Password alone is no longer enough', $n->place === 'login.php' && $n->get('/tenant/dashboard.php')->place === 'login.php');
    $code = static fn(Browser $b, string $v) => $b->post('/tenant/login.php', ['step' => 'code', 'otp' => $v]);
    check('A used code is refused', $code($n, $used)->place === '');
    check('A fresh code signs in', $code($n, $otp($key, 1))->place === 'dashboard.php');
    $n = $login('TSTA', 'tenant_admin'); check('A recovery code signs in', $code($n, $recovery[0])->place === 'dashboard.php');
    $n2 = $login('TSTA', 'tenant_admin'); check('A recovery code works only once', $code($n2, $recovery[0])->place === '');

    // ------------------------------------------------------------ Sessions and password change
    $victim = (int) value("SELECT id FROM auth_sessions WHERE account_type = 'tenant_user' AND account_id = ? AND revoked_at IS NULL ORDER BY id LIMIT 1", [$t['A']['u']['teller']]);
    $n->post('/tenant/security.php', ['action' => 'end_session', 'session_id' => $victim]);
    check('Nobody can end another person\'s session by ID', value('SELECT revoked_at IS NULL FROM auth_sessions WHERE id = ?', [$victim]) == 1);
    $other = $login('TSTA', 'teller'); $newPass = 'Quiet-harbour-violet-73';
    $teller->post('/tenant/security.php', ['action' => 'password', 'current' => $strong, 'password' => $newPass, 'repeat' => $newPass]);
    check('Password change keeps this session', $teller->get('/tenant/dashboard.php')->status === 200);
    check('Password change ends other sessions', $other->get('/tenant/dashboard.php')->place === 'login.php');
    $cookie = $teller->cookie(); $teller->get('/tenant/dashboard.php'); preg_match('/name="csrf" value="([a-f0-9]+)"/', $teller->body, $m); $teller->raw('/tenant/logout.php', ['csrf' => $m[1]]);
    check('Signing out ends on its own page', $teller->place === 'logout.php' && $teller->get('/tenant/logout.php')->has('You have signed out') && $teller->has('k-away') && !$teller->has('style="')); check('Which holds nothing to steal or send', !$teller->has('name="csrf"') && $teller->get('/tenant/dashboard.php')->place === 'login.php'); $x = new Browser($url); check('A stranger does not see it', $x->get('/tenant/logout.php')->place === 'login.php');
    check('Sign-out ends the session', $teller->get('/tenant/dashboard.php')->place === 'login.php' && (new Browser($url))->get('/tenant/dashboard.php', ["Cookie: KUDIX_TENANT=$cookie"])->place === 'login.php');

    // ------------------------------------------------------------ Password reset
    $forgot = static function (string $user) use ($url): string {
        // curl hides its cookies when the Host header is changed, so the cookie is sent by hand.
        $b = new Browser($url); $b->get('/tenant/forgot_password.php'); preg_match('/name="csrf" value="([a-f0-9]+)"/', $b->body, $m); $jar = 'Cookie: KUDIX_TENANT=' . $b->cookie();
        $sent = $b->raw('/tenant/forgot_password.php', ['csrf' => $m[1], 'code' => 'TSTA', 'username' => $user], ['Host: evil.example', $jar])->place;
        return $sent . preg_replace('/value="[a-f0-9]{64}"/', '', $b->get('/tenant/forgot_password.php', [$jar])->body);
    };
    check('Reset request does not reveal whether an account exists', str_contains($known = $forgot('teller'), 'a reset link has been sent') && $known === $forgot('nobody'));
    $mail = array_map('file_get_contents', glob("$dir/outbox/*.txt"));
    check('One message is written, using the configured address', count($mail) === 1 && str_contains($mail[0], "$url/tenant/reset_password.php") && !str_contains($mail[0], 'evil.example'));
    preg_match('/token=([a-f0-9]{64})/', $mail[0] ?? '', $m);
    check('A tenant link does not work on the platform', (new Browser($url))->get("/super_admin/reset_password.php?token=$m[1]")->has('no longer works'));
    run('UPDATE auth_tokens SET expires_at = DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 SECOND) WHERE token_hash = ?', [hash('sha256', $m[1])]);
    check('Expired link is refused', (new Browser($url))->get("/tenant/reset_password.php?token=$m[1]")->has('no longer works'));

    // ------------------------------------------------------------ Uploads
    if (!function_exists('imagecreatetruecolor')) { echo "SKIP  Upload tests need: php -d extension=gd\n"; }
    else {
        define('KUDIX_PRIVATE_DIR', $dir); eval(file_get_contents("$root/tools/blocks/UPLOAD.php")); $tmp = "$dir/up.bin"; $all = array_keys(KUDIX_UPLOAD_TYPES);
        $try = static function (string $bytes, int $max = 5242880) use ($tmp, $all): ?string { file_put_contents($tmp, $bytes); clearstatcache(); try { return validate_upload($tmp, $all, $max)[1]; } catch (DomainException) { return null; } };
        $im = imagecreatetruecolor(20, 20); ob_start(); imagejpeg($im); $jpg = ob_get_clean();
        $clean = $try($jpg . '<?php echo "hidden"; ?>');
        check('Image is accepted and hidden content removed', $clean !== null && !str_contains($clean, '<?php'));
        check('PHP file is refused', $try('<?php phpinfo();') === null);
        check('SVG and HTML are refused', $try('<svg xmlns="http://www.w3.org/2000/svg"><script/></svg>') === null && $try('<html><script></script></html>') === null);
        check('Oversized file is refused', $try($jpg, 100) === null);
        check('Plain PDF is accepted', $try("%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF") !== null);
        check('PDF with JavaScript is refused', $try("%PDF-1.4\n1 0 obj<</OpenAction 2 0 R/JS(x)>>endobj\n%%EOF") === null);
        $refused = false; try { store_upload(['error' => 0, 'tmp_name' => $tmp, 'name' => 'x'], 1, 'kyc', $all, 5000); } catch (DomainException) { $refused = true; }
        check('A server path cannot pose as an upload', $refused);
    }

    // ------------------------------------------------------------ Limits, production mode, logs
    for ($i = 0; $i < 30; $i++) { add('login_attempts', ['account_type' => 'tenant_user', 'identifier_hash' => str_repeat('0', 64), 'ip_address' => '127.0.0.1']); }
    check('Too many failures from one address are blocked', $login('TSTA', 'auditor')->status === 429);
    $logs = implode('', array_map('file_get_contents', glob("$dir/logs/*.log")));
    $trail = $db->query("SELECT GROUP_CONCAT(COALESCE(before_data,''), COALESCE(after_data,''), COALESCE(reason,'')) FROM audit_logs")->fetchColumn();
    check('Logs contain no passwords', !str_contains($logs . $trail, $strong) && !str_contains($logs . $trail, $newPass));
    check('Only the expected server error was logged', substr_count($logs, '[error]') === 1 && str_contains($logs, 'recorded fingerprint'), $logs);
    $j = json_decode(file_get_contents("$dir/kudix.json"), true); $j['environment'] = 'production'; file_put_contents("$dir/kudix.json", json_encode($j));
    check('Production refuses plain http', (new Browser($url))->get('/tenant/login.php')->status === 403);
    $j['environment'] = 'development'; $j['db']['password'] = 'definitely-wrong'; $j['db']['user'] = 'nobody_here'; file_put_contents("$dir/kudix.json", json_encode($j));
    $b = (new Browser($url))->get('/tenant/login.php');
    check('Database failure shows no technical detail', $b->status === 500 && !preg_match('/SQLSTATE|PDO|nobody_here/', $b->body));
} catch (Throwable $x) {
    check('Test completed', false, $x->getMessage() . ' line ' . $x->getLine());
} finally {
    if (is_resource($server)) { proc_terminate($server); proc_close($server); }
    if ($fail > 0) { echo "Details kept in $dir\n"; } else { remove_tree($dir); }
}
echo PHP_EOL . "$pass passed, $fail failed" . PHP_EOL;
exit($fail === 0 ? 0 : 1);

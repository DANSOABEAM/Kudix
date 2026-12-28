// Sign-in: rate limits, password check, optional second step, new session.

if ($kudixAccount !== null) { redirect('dashboard.php'); }
const DUMMY_HASH = '$2y$10$zBXFZUF5NrZWfzqFxIZXvei36XbALycH4JJTi1ZbEowaoyh8DGzrm';
$badLogin = 'Those details are not correct, or the account is temporarily locked. Check them and try again.';
$problem = null; $code = ''; $username = '';

/** Finds the account and locks only its own row, so other people can sign in at the same time. */
function find_login(string $code, string $username): ?array
{
    $about = KUDIX_IS_CUSTOMER
        // The institution must offer online access, and the customer must still be served.
        ? one("SELECT p.id, IF(EXISTS (SELECT 1 FROM plan_limits l WHERE l.limit_type = 'module' AND l.limit_key = 'customer_portal' AND l.is_enabled = 1 AND l.plan_id = (SELECT s.plan_id FROM subscriptions s WHERE s.tenant_id = t.id AND s.status <> 'superseded' ORDER BY s.id DESC LIMIT 1)) AND k.status IN ('active','inactive'), t.status, 'archived') AS tenant_status, c.max_failed_logins, c.lockout_minutes, LEAST(c.session_absolute_hours, 8) AS session_absolute_hours FROM customer_portal_users p JOIN customers k ON k.tenant_id = p.tenant_id AND k.id = p.customer_id JOIN tenants t ON t.id = p.tenant_id JOIN tenant_settings c ON c.tenant_id = t.id WHERE t.code = ? AND p.username = ?", [$code, $username])
        : (KUDIX_IS_TENANT
        ? one('SELECT u.id, t.status AS tenant_status, c.max_failed_logins, c.lockout_minutes, c.session_absolute_hours FROM users u JOIN tenants t ON t.id = u.tenant_id JOIN tenant_settings c ON c.tenant_id = t.id WHERE t.code = ? AND u.username = ?', [$code, $username])
        : one("SELECT id, 'active' AS tenant_status, 5 AS max_failed_logins, 15 AS lockout_minutes, 8 AS session_absolute_hours FROM platform_admins WHERE email = ?", [$username]));
    if ($about === null) { return null; }
    $row = one('SELECT id, ' . (KUDIX_PORTAL === 'platform' ? 'NULL AS tenant_id' : 'tenant_id') . ', ' . (KUDIX_IS_CUSTOMER ? '(SELECT k.display_name FROM customers k WHERE k.tenant_id = a.tenant_id AND k.id = a.customer_id) AS full_name' : 'full_name') . ', password_hash, status, failed_logins, COALESCE(locked_until > UTC_TIMESTAMP(), 0) AS is_locked FROM ' . KUDIX_ACCOUNT_TABLE . ' a WHERE id = ? FOR UPDATE', [$about['id']]);
    return $row === null ? null : $row + $about;
}
function record_attempt(string $identifier, ?array $a, bool $ok, ?string $why): void
{
    q('INSERT INTO login_attempts (account_type, tenant_id, account_id, identifier_hash, ip_address, user_agent, succeeded, failure_reason) VALUES (?,?,?,?,?,?,?,?)', [KUDIX_ACCOUNT_TYPE, $a['tenant_id'] ?? null, $a['id'] ?? null, $identifier, client_ip(), client_agent(), $ok, $why]);
}
/** Counts a failure and locks the account at its limit. The row is already locked for update. */
function count_failure(array $a): void
{
    $n = (int) $a['failed_logins'] + 1; $lock = $n >= max(1, (int) $a['max_failed_logins']);
    if ($lock) { q('UPDATE ' . KUDIX_ACCOUNT_TABLE . ' SET failed_logins = 0, locked_until = DATE_ADD(UTC_TIMESTAMP(), INTERVAL ? MINUTE) WHERE id = ?', [(int) $a['lockout_minutes'], $a['id']]); }
    else { q('UPDATE ' . KUDIX_ACCOUNT_TABLE . ' SET failed_logins = ? WHERE id = ?', [$n, $a['id']]); }
    audit($lock ? 'login.locked' : 'login.failed', 'denied', ['account' => $a]);
    // At the bell only, and once a day, so that nobody can flood a person with messages by guessing.
    if ($lock && KUDIX_PORTAL !== 'platform') { $who = KUDIX_IS_TENANT ? 'user_id' : 'customer_portal_user_id'; $say = 'Your account was locked for a while'; if (one("SELECT id FROM notifications WHERE tenant_id = ? AND $who = ? AND title = ? AND created_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 DAY) LIMIT 1", [$a['tenant_id'], $a['id'], $say]) === null) { q("INSERT INTO notifications (tenant_id, $who, title, body, link) VALUES (?,?,?,?, 'security.php')", [$a['tenant_id'], $a['id'], $say, 'Someone entered a wrong password too often, last from address ' . client_ip() . '. If this was not you, change your password.']); } }
}
function finish_login(array $a, string $identifier): never
{
    global $db;
    $token = bin2hex(random_bytes(32));
    q('INSERT INTO auth_sessions (session_hash, account_type, account_id, tenant_id, ip_address, user_agent, last_seen_at, expires_at) VALUES (?,?,?,?,?,?,UTC_TIMESTAMP(), DATE_ADD(UTC_TIMESTAMP(), INTERVAL ? HOUR))', [hash('sha256', $token), KUDIX_ACCOUNT_TYPE, $a['id'], $a['tenant_id'], client_ip(), client_agent(), (int) $a['session_absolute_hours']]);
    q('UPDATE ' . KUDIX_ACCOUNT_TABLE . ' SET failed_logins = 0, locked_until = NULL, last_login_at = UTC_TIMESTAMP() WHERE id = ?', [$a['id']]);
    // A device that this account never used before is worth a word to its owner.
    $used = one('SELECT COUNT(*) AS n, COALESCE(SUM(user_agent = ?), 0) AS same FROM login_attempts WHERE account_type = ? AND account_id = ? AND succeeded = 1', [client_agent(), KUDIX_ACCOUNT_TYPE, $a['id']]);
    if ((int) $used['n'] > 0 && (int) $used['same'] === 0) { audit('login.new_device', 'success', ['account' => $a]); tell_owner($a, KUDIX_IS_CUSTOMER ? 'Your online access was opened from a new device' : 'Sign-in from a new device', device_name(client_agent()) . ', address ' . client_ip() . '. If this was not you, change your password and sign out the other devices.'); }
    record_attempt($identifier, $a, true, null);
    audit('login.succeeded', 'success', ['account' => $a]);
    $db->commit();
    $_SESSION = ['auth_token' => $token, 'proved_at' => time()];
    session_regenerate_id(true);
    // The sign-in page of this device shows the institution's own logo from now on.
    if (KUDIX_PORTAL !== 'platform') { remember_place((int) $a['tenant_id']); }
    redirect('dashboard.php');
}

if (($_SESSION['pending']['until'] ?? 0) < time()) { unset($_SESSION['pending']); }
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $step = input('step', 20);
    if ($step === 'cancel') { unset($_SESSION['pending']); redirect('login.php'); }
    $busy = (int) q('SELECT COUNT(*) FROM login_attempts WHERE ip_address = ? AND succeeded = 0 AND created_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 15 MINUTE)', [client_ip()])->fetchColumn() >= 30;
    if ($busy) {
        http_response_code(429); $problem = 'There have been too many attempts from this connection. Wait 15 minutes and try again.';
    } elseif (KUDIX_PORTAL !== 'platform' && q("SELECT setting_value FROM platform_settings WHERE setting_key = 'maintenance_mode'")->fetchColumn() === '1') {
        http_response_code(503); $problem = 'KUDIX is being updated, so sign-in is paused. Please try again shortly.';
    } elseif ($step === 'code') {
        $p = $_SESSION['pending'] ?? null;
        if ($p === null) { flash('warning', 'That sign-in took too long. Please start again.'); redirect('login.php'); }
        $db->beginTransaction();
        $a = find_login($p['code'], $p['username']);
        if ($a !== null && (int) $a['id'] === $p['id'] && !$a['is_locked'] && $a['status'] === 'active' && hash_equals($p['check'], hash('sha256', (string) $a['password_hash'])) && verify_second_factor($p['id'], input('otp', 40))) { finish_login($a, $p['identifier']); }
        if ($a !== null) { if (!$a['is_locked']) { count_failure($a); } record_attempt($p['identifier'], $a, false, 'second_factor'); }
        $db->commit();
        if (++$_SESSION['pending']['tries'] >= 5) { unset($_SESSION['pending']); flash('danger', 'Too many incorrect codes. Please sign in again.'); redirect('login.php'); }
        $problem = 'That code is not correct or has already been used. Wait for a new code and try again.';
    } else {
        $code = strtoupper(input('code', 20)); $username = input('username', 190);
        $password = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';
        $identifier = keyed_hash('login:' . KUDIX_PORTAL . ':' . strtolower("$code:$username"));
        $db->beginTransaction();
        $a = find_login($code, $username);
        $right = password_verify($password, $a['password_hash'] ?? DUMMY_HASH) && $a !== null && $a['password_hash'] !== null;
        if ($right && !$a['is_locked'] && $a['status'] === 'active') {
            if (!in_array($a['tenant_status'], ['trial', 'active', 'grace', 'read_only'], true)) {
                record_attempt($identifier, $a, false, 'tenant_unavailable'); $db->commit();
                $problem = KUDIX_IS_CUSTOMER ? 'Online access is not available at the moment. Please contact your institution.' : 'Your institution\'s access is not active. Ask your administrator to contact KUDIX.';
            } else {
                if (password_needs_rehash($a['password_hash'], PASSWORD_DEFAULT)) { $a['password_hash'] = password_hash($password, PASSWORD_DEFAULT); q('UPDATE ' . KUDIX_ACCOUNT_TABLE . ' SET password_hash = ? WHERE id = ?', [$a['password_hash'], $a['id']]); }
                if (one('SELECT id FROM auth_two_factor WHERE account_type = ? AND account_id = ? AND enabled_at IS NOT NULL', [KUDIX_ACCOUNT_TYPE, $a['id']]) === null) { finish_login($a, $identifier); }
                $db->commit();
                session_regenerate_id(true);
                $_SESSION['pending'] = ['id' => (int) $a['id'], 'code' => $code, 'username' => $username, 'identifier' => $identifier, 'check' => hash('sha256', $a['password_hash']), 'until' => time() + 300, 'tries' => 0];
                redirect('login.php');
            }
        } else {
            if ($a !== null && !$right && !$a['is_locked']) { count_failure($a); }
            record_attempt($identifier, $a, false, $a === null ? 'unknown_account' : (!$right ? 'password' : ($a['is_locked'] ? 'locked' : 'inactive')));
            $db->commit();
            $problem = $badLogin;
        }
    }
}

$second = isset($_SESSION['pending']);
$second ? auth_start('Enter your code', 'Open your authenticator app and enter the 6-digit code. You can also use a recovery code.')
        : auth_start('Sign in', KUDIX_IS_CUSTOMER ? 'See your savings, susu, deposits and loans.' : (KUDIX_IS_TENANT ? 'Use the institution code your administrator gave you.' : 'For authorised KUDIX staff only.'));
if ($problem !== null) { echo '<div class="alert alert-danger" role="alert"><i class="fa-solid fa-circle-exclamation" aria-hidden="true"></i><span>' . e($problem) . '</span></div>'; }
?>
<?php if ($second): ?>
<form method="post" novalidate>
  <?= csrf_field() ?>
  <label class="form-label" for="otp">Code</label>
  <input class="form-control form-control-lg k-otp" id="otp" name="otp" autocomplete="one-time-code" maxlength="24" required autofocus>
  <button class="btn btn-primary btn-lg w-100 mt-3" name="step" value="code">Continue</button>
  <button class="btn btn-link w-100 mt-2" name="step" value="cancel">Start again</button>
</form>
<?php else: ?>
<form method="post">
  <?= csrf_field() ?>
  <input type="hidden" name="step" value="password">
  <?php if (KUDIX_PORTAL !== 'platform'): if ($code === '') { $code = strtoupper(input('i', 20, $_GET)); } $known = remembered_place(); if ($code === '' && $known !== null) { $code = $known['code']; } ?>
  <div class="mb-3"><label class="form-label" for="code">Institution code</label><input class="form-control form-control-lg text-uppercase" id="code" name="code" maxlength="20" value="<?= e($code) ?>" autocomplete="organization" required<?= $code === '' ? ' autofocus' : '' ?>></div>
  <?php endif; ?>
  <div class="mb-3"><label class="form-label" for="username"><?= KUDIX_PORTAL !== 'platform' ? 'Username' : 'Email address' ?></label><input class="form-control form-control-lg" id="username" name="username" type="<?= KUDIX_PORTAL !== 'platform' ? 'text' : 'email' ?>" maxlength="190" value="<?= e($username) ?>" autocomplete="username" autocapitalize="none" required<?= KUDIX_PORTAL !== 'platform' && $code !== '' && $username === '' ? ' autofocus' : '' ?>></div>
  <div class="mb-3"><label class="form-label" for="password">Password</label>
    <div class="input-group"><input class="form-control form-control-lg" id="password" name="password" type="password" autocomplete="current-password" required><button class="btn btn-outline-secondary" type="button" id="showPassword" aria-label="Show password" aria-pressed="false"><i class="fa-solid fa-eye" aria-hidden="true"></i></button></div></div>
  <button class="btn btn-primary btn-lg w-100">Sign in</button>
  <p class="mt-3 text-center"><a href="forgot_password.php">Forgot your password?</a></p>
  <?php if (KUDIX_IS_TENANT): ?><p class="text-center mb-0">Managing all institutions? <a href="../super_admin/login.php">Platform sign-in</a></p><?php endif; ?>
  <?php if (KUDIX_IS_CUSTOMER): ?><p class="text-center mb-0">First time here? <a href="activate.php">Use your starting code</a></p><?php endif; ?>
</form>
<script nonce="<?= KUDIX_NONCE ?>">
document.getElementById('showPassword').addEventListener('click', function () {
  const p = document.getElementById('password'), show = p.type === 'password';
  p.type = show ? 'text' : 'password'; this.setAttribute('aria-pressed', show); this.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
});
</script>
<?php endif; ?>
<?php
auth_end();

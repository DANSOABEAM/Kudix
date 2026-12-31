// The signed-in person's password, two-factor sign-in, sessions and login history.

$me = require_login(true);
$context = KUDIX_ACCOUNT_TYPE . ':' . $me['id'];

/** Confirms the current password. Repeated failures end the session. */
function confirm_password(array $me): bool
{
    $hash = (string) q('SELECT password_hash FROM ' . KUDIX_ACCOUNT_TABLE . ' WHERE id = ?', [$me['id']])->fetchColumn();
    if (is_string($_POST['current'] ?? null) && password_verify($_POST['current'], $hash)) { unset($_SESSION['confirm_fails']); $_SESSION['proved_at'] = time(); return true; }
    audit('password.confirm_failed', 'denied');
    if (($_SESSION['confirm_fails'] = ($_SESSION['confirm_fails'] ?? 0) + 1) >= 5) {
        q("UPDATE auth_sessions SET revoked_at = UTC_TIMESTAMP(), revoke_reason = 'password checks failed' WHERE id = ?", [$me['session_id']]);
        redirect('login.php');
    }
    flash('danger', 'Your current password is not correct.');
    return false;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $action = input('action', 30);
    if ($action === 'password' && confirm_password($me)) {
        $new = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';
        $problem = password_problem($new, is_string($_POST['repeat'] ?? null) ? $_POST['repeat'] : '', (int) $me['password_min_length'], [$me['username'], $me['email'], $me['full_name']])
            ?? ($new === $_POST['current'] ? 'Choose a password you are not already using.' : null);
        if ($problem !== null) { flash('danger', $problem); }
        else { $db->beginTransaction(); save_password($me, $new, $me['session_id']); audit('password.changed'); tell_owner($me, 'Your password was changed', 'From ' . device_name(client_agent()) . ', address ' . client_ip() . '. If this was not you, tell ' . 'your administrator' . ' at once.'); $db->commit(); session_regenerate_id(true); flash('success', 'Password changed. Your other sessions were signed out.'); }
    } elseif ($action === 'email' && KUDIX_IS_TENANT && confirm_password($me)) {
        // The link for a forgotten password goes to this address, so the password is asked for first and older links stop working.
        $email = strtolower(input('email', 190)); $was = $me['email'];
        if (filter_var($email, FILTER_VALIDATE_EMAIL) === false) { flash('danger', 'Enter a valid email address.'); }
        elseif (one('SELECT id FROM users WHERE tenant_id = ? AND (email = ? OR username = ?) AND id <> ?', [$me['tenant_id'], $email, $email, $me['id']]) !== null) { flash('danger', 'Someone in your institution already uses that email address.'); }
        elseif ($email !== $was) {
            $db->beginTransaction(); q('UPDATE users SET email = ? WHERE tenant_id = ? AND id = ?', [$email, $me['tenant_id'], $me['id']]); q("UPDATE auth_tokens SET used_at = UTC_TIMESTAMP() WHERE account_type = 'tenant_user' AND account_id = ? AND used_at IS NULL", [$me['id']]);
            audit('email.changed', 'success', ['before' => ['email' => $was], 'after' => ['email' => $email]]); tell_owner($me, 'Your email address was changed', 'Links for a forgotten password now go to ' . $email . '. If this was not you, tell your administrator at once.'); $db->commit(); flash('success', 'Email address saved.');
        }
    } elseif ($action === '2fa_start' && !$me['two_factor'] && confirm_password($me)) {
        $_SESSION['new_2fa'] = encrypt_secret(random_bytes(20), $context);
    } elseif ($action === '2fa_cancel') {
        unset($_SESSION['new_2fa']);
    } elseif ($action === '2fa_confirm' && isset($_SESSION['new_2fa']) && !$me['two_factor']) {
        $step = totp_step(decrypt_secret($_SESSION['new_2fa'], $context), preg_replace('/\D/', '', input('otp', 20)));
        if ($step === null) { flash('danger', 'That code is not correct. Check that your phone sets its time automatically, then try the newest code.'); }
        else {
            $codes = []; for ($i = 0; $i < 8; $i++) { $codes[] = base32(random_bytes(10)); }
            $hashes = json_encode(array_map(static fn($c) => keyed_hash("recovery:{$me['id']}:$c"), $codes));
            $db->beginTransaction();
            q('INSERT INTO auth_two_factor (account_type, account_id, tenant_id, secret_encrypted, recovery_hashes, last_used_step, enabled_at) VALUES (?,?,?,?,?,?,UTC_TIMESTAMP())
               ON DUPLICATE KEY UPDATE secret_encrypted = VALUES(secret_encrypted), recovery_hashes = VALUES(recovery_hashes), last_used_step = VALUES(last_used_step), enabled_at = UTC_TIMESTAMP()', [KUDIX_ACCOUNT_TYPE, $me['id'], $me['tenant_id'], $_SESSION['new_2fa'], $hashes, $step]);
            q("UPDATE auth_sessions SET revoked_at = UTC_TIMESTAMP(), revoke_reason = 'two-factor enabled' WHERE account_type = ? AND account_id = ? AND revoked_at IS NULL AND id <> ?", [KUDIX_ACCOUNT_TYPE, $me['id'], $me['session_id']]);
            audit('two_factor.enabled'); tell_owner($me, 'Two-factor sign-in was turned on', 'You now enter a code from your phone each time you sign in.'); $db->commit();
            unset($_SESSION['new_2fa']); $_SESSION['show_codes'] = $codes;
        }
    } elseif ($action === '2fa_disable' && $me['two_factor'] && !$me['require_two_factor'] && confirm_password($me)) {
        $db->beginTransaction();
        q('UPDATE auth_two_factor SET enabled_at = NULL, recovery_hashes = NULL WHERE account_type = ? AND account_id = ?', [KUDIX_ACCOUNT_TYPE, $me['id']]);
        audit('two_factor.disabled'); tell_owner($me, 'Two-factor sign-in was turned off', 'From ' . device_name(client_agent()) . ', address ' . client_ip() . '. If this was not you, change your password at once.'); $db->commit();
        flash('warning', 'Two-factor sign-in is off.');
    } elseif ($action === 'end_session' || $action === 'end_others') {
        // The account conditions stop anyone ending another person's session by changing the ID.
        $sql = "UPDATE auth_sessions SET revoked_at = UTC_TIMESTAMP(), revoke_reason = 'ended by user' WHERE account_type = ? AND account_id = ? AND revoked_at IS NULL AND id <> ?"; $p = [KUDIX_ACCOUNT_TYPE, $me['id'], $me['session_id']];
        if ($action === 'end_session') { $sql .= ' AND id = ?'; $p[] = (int) input('session_id', 20); }
        $db->beginTransaction(); $n = q($sql, $p)->rowCount(); if ($n > 0) { audit('session.ended', 'success', ['after' => ['count' => $n]]); } $db->commit();
        flash($n > 0 ? 'success' : 'info', $n > 0 ? 'Session access removed.' : 'There was no other active session to end.');
    }
    redirect('security.php');
}

$codes = $_SESSION['show_codes'] ?? null; unset($_SESSION['show_codes']);
$sessions = q('SELECT id, ip_address, user_agent, created_at, last_seen_at FROM auth_sessions WHERE account_type = ? AND account_id = ? AND revoked_at IS NULL AND expires_at > UTC_TIMESTAMP() AND last_seen_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? MINUTE) ORDER BY last_seen_at DESC LIMIT 20', [KUDIX_ACCOUNT_TYPE, $me['id'], (int) $me['session_idle_minutes']])->fetchAll();
$history = q('SELECT created_at, ip_address, succeeded FROM login_attempts WHERE account_type = ? AND account_id = ? ORDER BY id DESC LIMIT 10', [KUDIX_ACCOUNT_TYPE, $me['id']])->fetchAll();
$needed = security_step_needed($me);
page_start('My security', 'Manage how you sign in to KUDIX.');
if ($needed !== null) { echo '<div class="alert alert-warning" role="alert"><i class="fa-solid fa-triangle-exclamation" aria-hidden="true"></i><span>' . e($needed) . '</span></div>'; }
?>
<style nonce="<?= KUDIX_NONCE ?>">
.codes{display:grid;grid-template-columns:repeat(auto-fit,minmax(13rem,1fr));gap:.5rem;font-family:Consolas,monospace;list-style:none;padding:0}
.codes li{background:#fff;border:1px solid var(--k-line);border-radius:6px;padding:.5rem .75rem}
.qr{width:11.5rem;max-width:100%;margin:0 0 1rem;padding:.25rem;background:#fff;border:1px solid var(--k-line);border-radius:10px}.qr svg{display:block;width:100%;height:auto}
.secret{font:600 1.05rem Consolas,monospace;overflow-wrap:anywhere}
</style>
<?php if ($codes !== null): ?>
<section class="k-panel k-panel-note"><h2>Save your recovery codes</h2><p>Each code works once if you lose your phone. They will not be shown again.</p><ul class="codes"><?php foreach ($codes as $c): ?><li><?= e(implode('-', str_split($c, 4))) ?></li><?php endforeach; ?></ul></section>
<?php endif; ?>
<div class="row g-4">
  <div class="col-xl-6"><section class="k-panel h-100"><h2>Change password</h2>
    <form method="post"><?= csrf_field() ?><input type="hidden" name="action" value="password">
      <div class="mb-3"><label class="form-label" for="current">Current password</label><input class="form-control" id="current" name="current" type="password" autocomplete="current-password" required></div>
      <div class="mb-3"><label class="form-label" for="new">New password</label><input class="form-control" id="new" name="password" type="password" autocomplete="new-password" minlength="<?= (int) $me['password_min_length'] ?>" maxlength="72" aria-describedby="newHelp" required><div class="form-text" id="newHelp">At least <?= (int) $me['password_min_length'] ?> characters.</div></div>
      <div class="mb-3"><label class="form-label" for="repeat">Repeat new password</label><input class="form-control" id="repeat" name="repeat" type="password" autocomplete="new-password" maxlength="72" required></div>
      <button class="btn btn-primary">Change password</button></form>
    <?php if (KUDIX_IS_TENANT): ?><details class="mt-3"<?= $me['email'] === null ? ' open' : '' ?>><summary>Email for a forgotten password: <?= $me['email'] === null ? 'not recorded' : e($me['email']) ?></summary><form method="post" class="mt-2"><?= csrf_field() ?><input type="hidden" name="action" value="email">
      <div class="mb-3"><label class="form-label" for="email">Your email address</label><input class="form-control" id="email" name="email" type="email" maxlength="190" autocomplete="email" value="<?= e($me['email'] ?? '') ?>" aria-describedby="emailHelp" required><div class="form-text" id="emailHelp">If you forget your password, KUDIX sends a link to this address.</div></div>
      <div class="mb-3"><label class="form-label" for="emailNow">Current password</label><input class="form-control" id="emailNow" name="current" type="password" autocomplete="current-password" required></div>
      <button class="btn btn-outline-secondary">Save email address</button></form></details><?php endif; ?></section></div>
  <div class="col-xl-6"><section class="k-panel h-100"><h2>Two-factor sign-in <span class="k-status <?= $me['two_factor'] ? 'is-good' : 'is-off' ?>"><?= $me['two_factor'] ? 'On' : 'Off' ?></span></h2>
  <?php if (isset($_SESSION['new_2fa']) && !$me['two_factor']): $key = base32(decrypt_secret($_SESSION['new_2fa'], $context)); ?>
    <p>Open an authenticator app on your phone, such as Google Authenticator, and scan this code.</p><div class="qr" data-qr="<?= e('otpauth://totp/' . rawurlencode('KUDIX:' . $me['username']) . "?secret=$key&issuer=KUDIX") ?>" data-qr-label="Code to scan with your authenticator app" hidden></div>
    <details class="mb-3"><summary>I cannot scan it</summary><p class="mb-1 mt-2">Choose to enter a setup key in the app, name it KUDIX, keep the type as time-based and enter this key:</p><p class="secret"><?= e(implode(' ', str_split($key, 4))) ?></p></details><script src="<?= asset('js/qr.js') ?>" defer></script>
    <form method="post"><?= csrf_field() ?><label class="form-label" for="otp">Code shown in the app</label><input class="form-control mb-3" id="otp" name="otp" inputmode="numeric" autocomplete="one-time-code" maxlength="8" required><button class="btn btn-primary" name="action" value="2fa_confirm">Turn on</button> <button class="btn btn-link" name="action" value="2fa_cancel" formnovalidate>Cancel</button></form>
  <?php elseif ($me['two_factor']): ?>
    <p>You enter a code from your authenticator app each time you sign in.</p>
    <?php if ($me['require_two_factor']): ?><p><?= KUDIX_IS_TENANT ? 'Your institution requires this' : 'Platform accounts need this' ?>, so it cannot be turned off.</p><?php else: ?>
    <form method="post" data-confirm="Turn off two-factor sign-in? Your account will be protected by your password only." data-confirm-label="Turn off"><?= csrf_field() ?><input type="hidden" name="action" value="2fa_disable"><label class="form-label" for="off">Current password</label><input class="form-control mb-3" id="off" name="current" type="password" autocomplete="current-password" required><button class="btn btn-outline-danger">Turn off</button></form><?php endif; ?>
  <?php else: ?>
    <p>Protect your account with a code from an app such as Google Authenticator or Microsoft Authenticator.</p>
    <form method="post"><?= csrf_field() ?><input type="hidden" name="action" value="2fa_start"><label class="form-label" for="on">Current password</label><input class="form-control mb-3" id="on" name="current" type="password" autocomplete="current-password" required><button class="btn btn-primary">Set up</button></form>
  <?php endif; ?></section></div>
  <div class="col-xl-7"><section class="k-panel h-100"><div class="k-panel-head"><h2>Active sessions</h2><?php if (count($sessions) > 1): ?><form method="post" data-confirm="Sign out everywhere except this device?" data-confirm-label="Sign out others"><?= csrf_field() ?><button class="btn btn-sm btn-outline-danger" name="action" value="end_others">Sign out others</button><input type="hidden" name="action" value="end_others"></form><?php endif; ?></div>
    <div class="table-responsive"><table class="table"><thead><tr><th>Device</th><th>Address</th><th>Last active</th><th></th></tr></thead><tbody>
    <?php foreach ($sessions as $s): ?>
      <tr><td><?= e(device_name((string) $s['user_agent'])) ?></td><td><?= e($s['ip_address']) ?></td><td><?= e(local_time($s['last_seen_at'])) ?></td><td class="text-end"><?php if ((int) $s['id'] === $me['session_id']): ?><span class="k-status is-good">This device</span><?php else: ?><form method="post"><?= csrf_field() ?><input type="hidden" name="session_id" value="<?= (int) $s['id'] ?>"><button class="btn btn-sm btn-outline-secondary" name="action" value="end_session">End</button></form><?php endif; ?></td></tr>
    <?php endforeach; ?></tbody></table></div></section></div>
  <div class="col-xl-5"><section class="k-panel h-100"><h2>Recent sign-ins</h2><div class="table-responsive"><table class="table"><thead><tr><th>Time</th><th>Address</th><th>Result</th></tr></thead><tbody>
    <?php foreach ($history as $h): ?><tr><td><?= e(local_time($h['created_at'])) ?></td><td><?= e($h['ip_address']) ?></td><td><span class="k-status <?= $h['succeeded'] ? 'is-good' : 'is-bad' ?>"><?= $h['succeeded'] ? 'Signed in' : 'Failed' ?></span></td></tr><?php endforeach; ?></tbody></table></div></section></div>
</div>
<?php
page_end();

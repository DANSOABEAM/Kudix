// Password reset request. The answer is the same whether or not the account exists.

$place = KUDIX_PORTAL === 'platform' ? null : sign_in_place();
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $code = strtoupper(input('code', 20)); $username = input('username', 190);
    $mail = null; $db->beginTransaction();
    $a = KUDIX_IS_CUSTOMER
        ? one("SELECT p.id, p.tenant_id, k.display_name AS full_name, p.email FROM customer_portal_users p JOIN customers k ON k.tenant_id = p.tenant_id AND k.id = p.customer_id AND k.status IN ('active','inactive') JOIN tenants t ON t.id = p.tenant_id WHERE t.code = ? AND p.username = ? AND p.status = 'active' AND t.status IN ('trial','active','grace','read_only')", [$code, $username])
        : (KUDIX_IS_TENANT
        ? one("SELECT u.id, u.tenant_id, u.full_name, u.email FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE t.code = ? AND u.username = ? AND u.status = 'active' AND t.status IN ('trial','active','grace','read_only') FOR UPDATE", [$code, $username])
        : one("SELECT id, NULL AS tenant_id, full_name, email FROM platform_admins WHERE email = ? AND status = 'active' FOR UPDATE", [$username]));
    if (KUDIX_IS_CUSTOMER && $a !== null) { q('SELECT id FROM customer_portal_users WHERE id = ? FOR UPDATE', [$a['id']])->fetch(); }
    $byIp = (int) q("SELECT COUNT(*) FROM auth_tokens WHERE requested_ip = ? AND purpose = 'password_reset' AND created_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 HOUR)", [client_ip()])->fetchColumn();
    if ($a !== null && $a['email'] !== null && $byIp < 20) {
        $recent = (int) q("SELECT COUNT(*) FROM auth_tokens WHERE account_type = ? AND account_id = ? AND purpose = 'password_reset' AND created_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 HOUR)", [KUDIX_ACCOUNT_TYPE, $a['id']])->fetchColumn();
        if ($recent < 3) {
            $link = create_link('password_reset', (int) $a['id'], $a['tenant_id'] === null ? null : (int) $a['tenant_id'], 30);
            audit('password.reset_requested', 'success', ['account' => $a]);
            $mail = [$a['email'], 'Reset your KUDIX password', "Hello {$a['full_name']},\n\nUse this link within 30 minutes to choose a new password:\n$link\n\nIf you did not ask for this, ignore this message."];
        }
    }
    $db->commit();
    flash('info', 'If those details match an active account, a reset link has been sent. It works for 30 minutes. If nothing arrives, ' . (KUDIX_IS_CUSTOMER ? 'ask your institution for a new starting code.' : 'contact your administrator.'));
    answer_then('forgot_password.php', static function () use ($mail): void { if ($mail !== null) { send_account_message(...$mail); } });
}
auth_start('Reset your password', 'We will send a link to the email address on your account.');
?>
<form method="post">
  <?= csrf_field() ?>
  <?php if (KUDIX_PORTAL !== 'platform'): ?><div class="mb-3"><label class="form-label" for="code">Institution code</label><input class="form-control form-control-lg text-uppercase" id="code" name="code" maxlength="20" value="<?= e($place['code'] ?? '') ?>" autocomplete="organization" required<?= $place === null ? ' autofocus' : '' ?>></div><?php endif; ?>
  <div class="mb-3"><label class="form-label" for="username"><?= KUDIX_PORTAL !== 'platform' ? 'Username' : 'Email address' ?></label><input class="form-control form-control-lg" id="username" name="username" type="<?= KUDIX_PORTAL !== 'platform' ? 'text' : 'email' ?>" maxlength="190" autocomplete="username" autocapitalize="none" required></div>
  <button class="btn btn-primary btn-lg w-100">Send reset link</button>
  <p class="mt-3 text-center"><a href="login.php">Back to sign in</a></p>
</form>
<?php
auth_end();

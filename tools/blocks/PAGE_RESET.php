// Choose a password from a single-use invitation or reset link.

$token = $_SERVER['REQUEST_METHOD'] === 'POST' ? input('token', 64) : input('token', 64, $_GET);
$problem = null;
function find_link(string $token, bool $lock): ?array
{
    if (!preg_match('/^[a-f0-9]{64}$/', $token)) { return null; }
    $sql = KUDIX_IS_CUSTOMER
        ? "SELECT k.id AS token_id, k.purpose, a.id, a.tenant_id, n.display_name AS full_name, a.username, a.email, GREATEST(c.password_min_length, 8) AS password_min_length FROM auth_tokens k JOIN customer_portal_users a ON a.id = k.account_id AND a.tenant_id = k.tenant_id JOIN customers n ON n.tenant_id = a.tenant_id AND n.id = a.customer_id AND n.status IN ('active','inactive') JOIN tenant_settings c ON c.tenant_id = a.tenant_id"
        : (KUDIX_IS_TENANT
        ? "SELECT k.id AS token_id, k.purpose, a.id, a.tenant_id, a.full_name, a.username, a.email, c.password_min_length FROM auth_tokens k JOIN users a ON a.id = k.account_id AND a.tenant_id = k.tenant_id JOIN tenant_settings c ON c.tenant_id = a.tenant_id"
        : "SELECT k.id AS token_id, k.purpose, a.id, NULL AS tenant_id, a.full_name, a.email AS username, a.email, 12 AS password_min_length FROM auth_tokens k JOIN platform_admins a ON a.id = k.account_id");
    return one($sql . " WHERE k.token_hash = ? AND k.account_type = ? AND k.used_at IS NULL AND k.expires_at > UTC_TIMESTAMP() AND k.purpose IN ('invitation','password_reset') AND a.status IN ('invited','active')" . ($lock ? ' FOR UPDATE' : ''), [hash('sha256', $token), KUDIX_ACCOUNT_TYPE]);
}
$link = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $new = is_string($_POST['password'] ?? null) ? $_POST['password'] : ''; $repeat = is_string($_POST['repeat'] ?? null) ? $_POST['repeat'] : '';
    $db->beginTransaction();
    $link = find_link($token, true);
    if ($link !== null) {
        $problem = password_problem($new, $repeat, (int) $link['password_min_length'], [$link['username'], $link['email'], $link['full_name']]);
        if ($problem === null) {
            save_password($link, $new, null);
            audit($link['purpose'] === 'invitation' ? 'account.activated' : 'password.reset', 'success', ['account' => $link]); if ($link['purpose'] !== 'invitation') { tell_owner($link, 'Your password was changed', 'It was set with a reset link, from address ' . client_ip() . '. If this was not you, tell ' . (KUDIX_IS_CUSTOMER ? 'your branch' : 'your administrator') . ' at once.'); }
            $db->commit(); if (KUDIX_PORTAL !== 'platform') { remember_place((int) $link['tenant_id']); }
            flash('success', 'Your password is set. Sign in to continue.');
            redirect('login.php');
        }
    }
    $db->commit();
} else { $link = find_link($token, false); }

if ($link === null) {
    auth_start('This link no longer works', 'It may have expired or already been used.');
    echo '<a class="btn btn-primary btn-lg w-100" href="forgot_password.php">Request a new link</a><p class="mt-3 text-center"><a href="login.php">Back to sign in</a></p>';
    auth_end(); exit;
}
// The link belongs to one institution, so the page shows its logo from the first visit.
if (KUDIX_PORTAL !== 'platform') { $GLOBALS['kudixPlace'] = place_shown('id = ?', [$link['tenant_id']]); }
auth_start('Choose your password', 'Use at least ' . $link['password_min_length'] . ' characters. A few unrelated words work well.');
if ($problem !== null) { echo '<div class="alert alert-danger" role="alert"><i class="fa-solid fa-circle-exclamation" aria-hidden="true"></i><span>' . e($problem) . '</span></div>'; }
?>
<form method="post" action="reset_password.php">
  <?= csrf_field() ?><input type="hidden" name="token" value="<?= e($token) ?>">
  <p>Account: <strong><?= e($link['username']) ?></strong></p>
  <div class="mb-3"><label class="form-label" for="password">New password</label><input class="form-control form-control-lg" id="password" name="password" type="password" autocomplete="new-password" minlength="<?= (int) $link['password_min_length'] ?>" maxlength="72" required autofocus></div>
  <div class="mb-3"><label class="form-label" for="repeat">Repeat new password</label><input class="form-control form-control-lg" id="repeat" name="repeat" type="password" autocomplete="new-password" maxlength="72" required></div>
  <button class="btn btn-primary btn-lg w-100">Set password</button>
</form>
<?php
auth_end();

// Sign-out. Accepts only a POST with a valid token, so other sites cannot sign users out. Afterwards the same address says goodbye.

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    if ($kudixAccount !== null) { redirect('dashboard.php'); } if (!isset($_SESSION['left'])) { redirect('login.php'); }
    html_head('Signed out');
    echo '<body class="k-stop k-away ' . (KUDIX_PORTAL === 'platform' ? 'is-platform' : 'is-tenant') . '">' . away_sky() . '<main class="k-glass"><div class="k-away-mark"><span class="k-plate is-kudix">' . logo_html() . '</span></div><p class="k-away-org">' . e($_SESSION['left']) . '</p><h1>You have signed out</h1><p>This device no longer has access to your records. See you soon.</p><a class="btn btn-primary" href="login.php" autofocus>Sign in again</a></main><script src="' . asset('js/kudix.js') . '"></script></body></html>'; exit;
}
csrf_check(); $left = KUDIX_PORTAL === 'platform' ? 'KUDIX platform' : (string) ($kudixAccount['tenant_name'] ?? 'KUDIX Micro Banking');
if ($kudixAccount !== null) {
    q("UPDATE auth_sessions SET revoked_at = UTC_TIMESTAMP(), revoke_reason = 'signed out' WHERE id = ? AND revoked_at IS NULL", [$kudixAccount['session_id']]);
    audit('logout');
}
$_SESSION = ['left' => $left];
session_regenerate_id(true);
redirect('logout.php');

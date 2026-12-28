// Which institution a sign-in or sign-up page belongs to, so that it shows that institution's logo beside the KUDIX logo.

/** An institution as these pages show it. Nobody is signed in yet, so the logo comes with the page instead of from the protected download. */
function place_shown(string $where, array $values): ?array
{
    $t = one("SELECT id, code, name, logo_path FROM tenants WHERE $where AND status IN ('trial','active','grace','read_only')", $values); if ($t === null) { return null; }
    $file = KUDIX_PRIVATE_DIR . '/uploads/' . $t['logo_path']; $logo = null; if ($t['logo_path'] !== null && is_file($file) && filesize($file) <= 1500000) { $logo = 'data:image/' . (str_ends_with($file, '.png') ? 'png' : 'jpeg') . ';base64,' . base64_encode((string) file_get_contents($file)); }
    return ['id' => (int) $t['id'], 'code' => $t['code'], 'name' => $t['name'], 'logo' => $logo];
}
/** The institution with this exact code. A wrong code counts as a failed attempt of this connection, so nobody can try out codes to find institutions. */
function place_by_code(string $code, bool $count = true): ?array
{
    static $seen = []; $code = strtoupper(trim($code)); if (preg_match('/^[A-Z0-9][A-Z0-9-]{2,19}$/', $code) !== 1) { return null; } if (array_key_exists($code, $seen)) { return $seen[$code]; }
    if ((int) q('SELECT COUNT(*) FROM login_attempts WHERE ip_address = ? AND succeeded = 0 AND created_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 15 MINUTE)', [client_ip()])->fetchColumn() >= 30) { return null; }
    $r = place_shown('code = ?', [$code]);
    if ($r === null && $count) { q("INSERT INTO login_attempts (account_type, identifier_hash, ip_address, user_agent, succeeded, failure_reason) VALUES (?,?,?,?,0,'unknown_institution')", [KUDIX_ACCOUNT_TYPE, keyed_hash("place:$code"), client_ip(), client_agent()]); }
    return $seen[$code] = $r;
}
/** Keeps the institution on this device for the next visit. The browser gets only a signed number. */
function remember_place(int $tenantId): void
{
    setcookie('KUDIX_PLACE', $tenantId . '.' . keyed_hash('place:' . KUDIX_PORTAL . ':' . $tenantId), ['expires' => time() + 180 * 86400, 'path' => rtrim(dirname($_SERVER['SCRIPT_NAME']), '/\\') . '/', 'secure' => is_https(), 'httponly' => true, 'samesite' => 'Lax']);
}
/** The institution that was last used on this device. */
function remembered_place(): ?array
{
    static $r = false; if ($r !== false) { return $r; } $v = $_COOKIE['KUDIX_PLACE'] ?? '';
    return $r = is_string($v) && preg_match('/^(\d{1,12})\.([a-f0-9]{64})$/', $v, $m) === 1 && hash_equals(keyed_hash('place:' . KUDIX_PORTAL . ':' . $m[1]), $m[2]) ? place_shown('id = ?', [$m[1]]) : null;
}
/** The institution of this page: that of the person's own link, else of the code that was typed or came with the address, else the last one on this device. */
function sign_in_place(): ?array
{
    if (KUDIX_PORTAL === 'platform') { return null; } if (isset($GLOBALS['kudixPlace'])) { return $GLOBALS['kudixPlace']; }
    $typed = input('code', 20); $asked = $typed !== '' ? $typed : input('i', 20, $_GET); if ($asked === '' && isset($_SESSION['pending']['code'])) { $asked = (string) $_SESSION['pending']['code']; $typed = $asked; }
    // A code that was sent with a password is already counted by the sign-in itself.
    return $asked !== '' ? place_by_code($asked, $typed === '') : remembered_place();
}

// The page asks for name and logo as soon as a code has been typed.
if (KUDIX_PORTAL !== 'platform' && $_SERVER['REQUEST_METHOD'] === 'POST' && input('step', 20) === 'place') {
    csrf_check(); $p = place_by_code(input('code', 20)); while (ob_get_level() > 0) { ob_end_clean(); } header('Content-Type: application/json; charset=UTF-8');
    echo json_encode($p === null ? new stdClass() : ['name' => $p['name'], 'logo' => $p['logo'], 'initials' => initials($p['name'])], JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE); exit;
}

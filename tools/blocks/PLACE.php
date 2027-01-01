// Which institution a sign-in or sign-up page belongs to, so that it shows that institution's name.

/** An institution as these pages show it. */
function place_shown(string $where, array $values): ?array
{
    $t = one("SELECT id, code, name, (SELECT s.brand_primary FROM tenant_settings s WHERE s.tenant_id = tenants.id) AS colour FROM tenants WHERE $where AND status IN ('trial','active','grace','read_only')", $values); if ($t === null) { return null; }
    return ['id' => (int) $t['id'], 'code' => $t['code'], 'name' => $t['name'], 'colour' => $t['colour']];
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
/** What was typed as the institution: its code, or its email address. Returns the code, and something that fits no institution when the address is unknown or shared by several. */
function institution_code(string $typed): string
{
    $typed = trim($typed); if (!str_contains($typed, '@')) { return strtoupper($typed); }
    $r = q('SELECT code FROM tenants WHERE email = ? LIMIT 2', [mb_strtolower($typed)])->fetchAll(PDO::FETCH_COLUMN); return count($r) === 1 ? (string) $r[0] : mb_substr($typed, 0, 190);
}
/** Keeps the institution on this device for the next visit. The browser gets only a signed number. */
function remember_place(int $tenantId): void
{
    setcookie('KUDIX_PLACE', $tenantId . '.' . keyed_hash('place:' . KUDIX_PORTAL . ':' . $tenantId), ['expires' => time() + 180 * 86400, 'path' => slot_path($GLOBALS['kudixSlotNow'] ?? KUDIX_SLOT), 'secure' => is_https(), 'httponly' => true, 'samesite' => 'Lax']);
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
    $typed = input('code', 190); $asked = $typed !== '' ? $typed : input('i', 20, $_GET); if ($asked === '' && isset($_SESSION['pending']['code'])) { $asked = (string) $_SESSION['pending']['code']; $typed = $asked; }
    // A code that was sent with a password is already counted by the sign-in itself.
    // The name is shown for a code only, so that nobody can find out which address belongs to which institution.
    return str_contains($asked, '@') ? remembered_place() : ($asked !== '' ? place_by_code($asked, $typed === '') : remembered_place());
}

// The page asks for the name as soon as a code has been typed.
if (KUDIX_PORTAL !== 'platform' && $_SERVER['REQUEST_METHOD'] === 'POST' && input('step', 20) === 'place') {
    csrf_check(); $p = place_by_code(input('code', 20)); while (ob_get_level() > 0) { ob_end_clean(); } header('Content-Type: application/json; charset=UTF-8');
    echo json_encode($p === null ? new stdClass() : ['name' => $p['name']], JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE); exit;
}

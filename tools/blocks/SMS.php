// The one SMS connection of KUDIX. The Super Admin sets it up once, and every institution sends through it under its own name.

/** The connection as saved, with its key, or null when none was saved. 'on' says whether it is in use. */
function sms_gateway(): ?array
{
    $v = q("SELECT setting_value FROM platform_settings WHERE setting_key = 'sms_gateway'")->fetchColumn(); if (!is_string($v) || $v === '') { return null; } $on = q("SELECT setting_value FROM platform_settings WHERE setting_key = 'sms_on'")->fetchColumn() === '1';
    try { $x = json_decode(decrypt_secret($v, 'platform_sms'), true); } catch (Throwable) { $x = null; }
    if (!is_array($x) || !is_array($x['set'] ?? null)) { kudix_log('error', 'The saved SMS key can no longer be read. The Super Admin must enter it again.'); return ['id' => null, 'set' => [], 'secret' => [], 'unreadable' => true, 'on' => false, 'notice' => '', 'tested_at' => null, 'result' => null]; }
    return $x + ['id' => null, 'secret' => [], 'unreadable' => false, 'on' => $on, 'notice' => '', 'tested_at' => null, 'result' => null];
}
/**
 * The name an institution's SMS come from: as the Super Admin wrote it, otherwise made from the institution's own name.
 * Phone networks show at most 11 letters and numbers. A longer name loses words such as Microfinance and Limited first, then keeps the whole words that fit.
 */
function sms_name(string $name, ?string $own = null): string
{
    if (trim((string) $own) !== '') { return trim((string) $own); }
    $tidy = static fn(string $v): string => trim((string) preg_replace('/\s+/', ' ', $v)); $n = $tidy((string) preg_replace('/[^A-Za-z0-9]+/', ' ', str_replace(["'", '’'], '', strtr($name, ['é' => 'e', 'è' => 'e', 'É' => 'E', 'ɛ' => 'e', 'Ɛ' => 'E', 'ɔ' => 'o', 'Ɔ' => 'O', 'ŋ' => 'n', 'á' => 'a', 'ó' => 'o', 'ö' => 'o', 'ü' => 'u', 'í' => 'i', 'ñ' => 'n']))));
    if (strlen($n) > 11) { $short = $tidy((string) preg_replace('/\b(micro|finance|microfinance|financial|services?|savings|loans?|credit|susu|union|cooperative|company|co|limited|ltd|plc|enterprises?|ventures?|institution|group|ghana|the|and|of)\b/i', ' ', $n)); if (strlen($short) >= 3) { $n = $short; } }
    if (strlen($n) > 11) { $fit = ''; foreach (explode(' ', $n) as $w) { if (strlen(trim("$fit $w")) > 11) { break; } $fit = trim("$fit $w"); } $n = strlen($fit) >= 3 ? $fit : substr($n, 0, 11); }
    return strlen($n) >= 3 && preg_match('/[A-Za-z]/', $n) === 1 ? trim($n) : 'Institution';
}
/** Whether a name can stand as the sender of an SMS: 3 to 11 letters, numbers and simple signs, with at least one letter. */
function sms_name_good(string $v): bool { return preg_match('/^(?=.*[A-Za-z])[A-Za-z0-9][A-Za-z0-9 .&_-]{1,9}[A-Za-z0-9.]$/', $v) === 1; }
/** The connection ready to send for one institution, or null while SMS is off. */
function sms_for(int $t): ?array
{
    static $g = false, $names = []; if ($g === false) { $g = sms_gateway(); } if ($g === null || !$g['on']) { return null; }
    if (!isset($names[$t])) { $x = one('SELECT t.name, s.sms_sender FROM tenants t JOIN tenant_settings s ON s.tenant_id = t.id WHERE t.id = ?', [$t]); $names[$t] = sms_name((string) ($x['name'] ?? ''), $x['sms_sender'] ?? null); }
    return ['set' => ['sender' => $names[$t]] + $g['set']] + $g;
}

// Changes that an institution asks for in its settings. Nothing but its colour changes before the platform team approves it.

// Part of the settings => [name, table, columns and how they are called].
const CHANGE_PARTS = [
    'profile' => ['Institution profile', 'tenants', ['name' => 'Name', 'legal_name' => 'Legal name', 'email' => 'Email address', 'phone' => 'Phone', 'address' => 'Address', 'city' => 'City or town', 'region' => 'Region', 'registration_number' => 'Registration number', 'licence_category' => 'Licence category', 'licence_number' => 'Licence number']],
    'logo' => ['Logo', 'tenants', ['logo_path' => 'Logo']],
    'receipts' => ['Receipts', 'tenant_settings', ['receipt_header' => 'Line under the name', 'receipt_footer' => 'Closing line']],
    'regional' => ['Dates and time', 'tenant_settings', ['timezone' => 'Timezone', 'date_format' => 'Date style']],
    'security' => ['Sign-in security', 'tenant_settings', ['password_min_length' => 'Shortest password (characters)', 'password_expiry_days' => 'Password lasts (days)', 'max_failed_logins' => 'Wrong passwords before locking', 'lockout_minutes' => 'Lock lasts (minutes)', 'session_idle_minutes' => 'Sign out when idle for (minutes)', 'session_absolute_hours' => 'Sign out after (hours)', 'require_two_factor' => 'Everyone must use two-factor sign-in']],
    'banking' => ['Customers and transactions', 'tenant_settings', ['require_kyc_approval' => 'A customer must have approved KYC before opening an account', 'allow_interbranch' => 'Customers may use their account at any branch']],
    'approvals' => ['Approving your own entries', 'tenant_settings', ['allow_self_approval' => 'One person may enter and approve', 'self_approval_max' => 'Up to this amount']],
];
/** One value of a change in words. The logo is shown as a picture by the page itself. */
function change_words(string $column, mixed $v): string
{
    if ($v === null || $v === '') { return $column === 'logo_path' ? 'No logo' : 'Empty'; }
    return match ($column) { 'require_two_factor', 'require_kyc_approval', 'allow_interbranch', 'allow_self_approval' => (int) $v === 1 ? 'Yes' : 'No', 'self_approval_max' => money($v), 'date_format' => gmdate((string) $v), 'timezone' => str_replace('_', ' ', (string) $v), default => (string) $v };
}
/** What a change holds: column => [as it was, as it should be]. Only columns of its own part count. */
function change_values(array $c): array
{
    $old = json_decode((string) $c['before_data'], true) ?: []; $new = json_decode((string) $c['after_data'], true) ?: []; $r = [];
    foreach (CHANGE_PARTS[$c['section']][2] ?? [] as $k => $name) { if (array_key_exists($k, $new)) { $r[$k] = [$old[$k] ?? null, $new[$k]]; } } return $r;
}
/** Asks for a change. Call inside attempt(), after lock_tenant(). $old is the row as it is now. */
function ask_change(int $t, string $part, array $old, array $new): void
{
    need(one("SELECT id FROM institution_changes WHERE tenant_id = ? AND section = ? AND status = 'pending'", [$t, $part]) === null, 'A change here is already waiting for approval. Cancel it first if you want to ask for something else.');
    $new = array_filter($new, static fn($x, $k) => (string) $x !== (string) $old[$k], ARRAY_FILTER_USE_BOTH); need($new !== [], 'Nothing was changed.'); $was = array_intersect_key($old, $new); $json = static fn(array $x): string => json_encode($x, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    q('INSERT INTO institution_changes (tenant_id, section, before_data, after_data, requested_by) VALUES (?,?,?,?,?)', [$t, $part, $json($was), $json($new), $GLOBALS['kudixAccount']['id']]); $id = (int) $GLOBALS['db']->lastInsertId();
    audit('settings.change_requested', 'success', ['target_type' => 'institution_change', 'target_id' => $id, 'before' => $was, 'after' => $new]);
}

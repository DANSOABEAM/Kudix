// Customer rules: who may see a record, form fields, duplicate checks and what KYC needs.

const CUSTOMER_TYPES = ['individual' => 'Individual', 'joint' => 'Joint', 'group' => 'Group', 'corporate' => 'Business or organisation'];
const DOCUMENT_TYPES = ['ghana_card' => 'Ghana Card', 'passport' => 'Passport', 'voter_id' => 'Voter ID', 'driver_licence' => 'Driver\'s licence', 'proof_of_address' => 'Proof of address', 'signature' => 'Signature', 'registration' => 'Registration certificate', 'resolution' => 'Resolution or mandate', 'other' => 'Other'];
const CONSENT_TYPES = ['data_processing' => 'Keeping and using personal data', 'sms' => 'SMS messages', 'email' => 'Email messages'];

function find_customer(int $t, int $id, string $scope, bool $lock = false): ?array { [$w, $p] = customer_filter($scope); return one("SELECT c.* FROM customers c WHERE c.tenant_id = ? AND c.id = ? AND $w" . ($lock ? ' FOR UPDATE' : ''), [$t, $id, ...$p]); }
/** Finds the customer for new business by name, number or phone. Each result opens $page for that customer. $more adds a column: it gets the rows and gives [heading, [customer id => [cell, what stands in place of Choose, or null]]]. */
function pick_customer(int $t, string $scope, string $page, string $find, ?callable $more = null): void
{
    [$w, $p] = customer_filter($scope); $p = [$t, ...$p]; if ($find !== '') { $phone = parse_phone($find) ?? $find; $w .= ' AND (c.display_name LIKE ? OR c.customer_number LIKE ? OR c.phone = ? OR c.alt_phone = ? OR c.loan_account_number = ? OR c.id IN (SELECT z.customer_id FROM savings_accounts z WHERE z.tenant_id = c.tenant_id AND z.account_number = ?))'; $like = '%' . addcslashes($find, '%_\\') . '%'; array_push($p, $like, $like, $phone, $phone, $find, $find); }
    $rows = q("SELECT c.id, c.display_name, c.customer_number, c.phone, c.kyc_status, b.name AS branch FROM customers c JOIN branches b ON b.tenant_id = c.tenant_id AND b.id = c.branch_id WHERE c.tenant_id = ? AND c.status IN ('active','pending') AND $w ORDER BY " . ($find === '' ? 'c.id DESC' : 'c.display_name') . ' LIMIT 20', $p)->fetchAll();
    echo '<section class="k-panel"><div class="k-panel-head"><h2>Choose the customer</h2>' . (can('customers.create') ? '<a class="btn btn-outline-primary" href="customer_add.php">Add a new customer</a>' : '') . '</div><form class="k-filters k-pick" method="get" role="search">' . field('number', 'Name, customer or account number, or phone', $find, 'search', ['maxlength' => 40, 'autofocus' => true]) . '<button class="btn btn-primary">Search</button></form>';
    [$head, $extra] = $more !== null && $rows !== [] ? $more($rows) : ['', []];
    if ($rows === []) { echo '<p class="k-empty">' . ($find === '' ? 'No customers yet.' : 'No customer matches.') . '</p>'; }
    else { echo '<h3 class="h6 mt-3">' . ($find === '' ? 'Newest customers' : (count($rows) === 20 ? 'First 20 matches' : 'Matches')) . '</h3><div class="table-responsive"><table class="table"><thead><tr><th>Customer</th><th>Phone</th><th>Branch</th><th>KYC</th>' . ($head !== '' ? '<th>' . e($head) . '</th>' : '') . '<th></th></tr></thead><tbody>'; foreach ($rows as $r) { [$cell, $instead] = $extra[(int) $r['id']] ?? ['', null]; echo '<tr><td>' . who($r['id'], $r['display_name'], $r['customer_number'], "$page?customer=" . $r['id']) . '</td><td>' . e($r['phone'] ?? '-') . '</td><td>' . e($r['branch']) . '</td><td>' . badge($r['kyc_status']) . '</td>' . ($head !== '' ? "<td>$cell</td>" : '') . '<td>' . ($instead ?? '<a class="btn btn-sm btn-primary" href="' . "$page?customer=" . (int) $r['id'] . '">Choose<span class="visually-hidden"> ' . e($r['display_name']) . '</span></a>') . '</td></tr>'; } echo '</tbody></table></div>'; }
    echo '</section>';
}
/** The customer that a phone number, customer number or account number points at, when there is exactly one. Names are chosen from the list. */
function customer_by(int $t, string $scope, string $text): ?int
{
    if ($text === '') { return null; } $digits = preg_replace('/\D/', '', $text); $long = strlen($digits) >= 10; $phone = parse_phone($text) ?? $text; [$w, $p] = customer_filter($scope);
    $r = q("SELECT c.id FROM customers c WHERE c.tenant_id = ? AND c.status IN ('active','pending') AND $w AND (c.customer_number = ? OR c.phone = ? OR c.alt_phone = ?" . ($long ? ' OR c.loan_account_number = ? OR c.id IN (SELECT z.customer_id FROM savings_accounts z WHERE z.tenant_id = c.tenant_id AND z.account_number = ?)' : '') . ') LIMIT 2', [$t, ...$p, strtoupper($text), $phone, $phone, ...($long ? [$digits, $digits] : [])])->fetchAll();
    return count($r) === 1 ? (int) $r[0]['id'] : null;
}
/** The area and the officer in charge of a customer, for a list of facts. */
function officer_facts(int $t, int $customer): string
{
    $x = one('SELECT a.name AS area, u.full_name AS officer FROM customers c LEFT JOIN areas a ON a.tenant_id = c.tenant_id AND a.id = c.area_id LEFT JOIN users u ON u.tenant_id = c.tenant_id AND u.id = c.assigned_officer_id WHERE c.tenant_id = ? AND c.id = ?', [$t, $customer]) ?? [];
    return '<dt>Area</dt><dd>' . e($x['area'] ?? 'None') . '</dd><dt>Officer in charge</dt><dd>' . e($x['officer'] ?? 'None') . '</dd>';
}
/** Branches where the person may start new business. */
function working_branches(int $t, string $scope): array { [$w, $p] = branch_filter($scope === 'own' ? 'branch' : $scope, 'id'); return array_column(q("SELECT id, name FROM branches WHERE tenant_id = ? AND status = 'active' AND $w ORDER BY is_head_office DESC, name", [$t, ...$p])->fetchAll(), 'name', 'id'); }
function staff_in(int $t, int $branch): array { return array_column(q("SELECT u.id, u.full_name FROM users u JOIN user_branches b ON b.tenant_id = u.tenant_id AND b.user_id = u.id AND b.branch_id = ? WHERE u.tenant_id = ? AND u.status = 'active' ORDER BY u.full_name", [$branch, $t])->fetchAll(), 'full_name', 'id'); }

/** The area list and the officer list. Choosing an area chooses its officer and branch, and choosing an officer first chooses their area. */
function area_inputs(array $areas, array $officers, array $v, bool $must = true, string $more = ''): string
{
    $map = array_map(static fn($a) => [$a['cashier'] !== null ? (int) $a['cashier_user_id'] : 0, (int) $a['branch_id']], $areas); $names = array_map(static fn($a) => $a['name'] . ', ' . $a['branch'], $areas);
    return '<div class="' . ($more === '' ? 'k-grid' : 'k-four') . '" data-areas="' . e((string) json_encode($map === [] ? new stdClass() : $map)) . '">' . choice('area_id', 'Area', ['' => 'Choose the area'] + $names, $v['area_id'] ?? '', ['required' => $must], 'The officer of the area is chosen for you') . choice('officer', 'Officer', ['' => 'Officer of the area'] + officer_names($officers), $v['officer'] ?? '', [], 'Every officer, with the areas where they work') . $more . '</div>';
}
/** Reads the area and officer. The officer of the area is used when none is chosen. Returns [area or null, officer ID or null, branch ID or null]. */
function area_values(int $t, array $areas): array
{
    $area = (int) input('area_id', 20); $o = (int) input('officer', 20); need($area === 0 || isset($areas[$area]), 'Choose an area from the list.'); $a = $areas[$area] ?? null; if ($o === 0 && $a !== null && $a['cashier'] !== null) { $o = (int) $a['cashier_user_id']; }
    need($o === 0 || isset(officers($t)[$o]), 'Choose an officer who is active.'); return [$a, $o ?: null, $a === null ? null : (int) $a['branch_id']];
}
const GUARANTOR_FIELDS = ['full_name' => ['Full name', 150], 'relationship' => ['Relationship to the customer', 60], 'phone' => ['Phone', 25], 'alt_phone' => ['Second phone (optional)', 25], 'id_type' => ['ID type', 40], 'id_number' => ['ID number', 60], 'occupation' => ['Occupation', 100], 'workplace' => ['Place of work (optional)', 150], 'address' => ['House or area where they live', 255]];
/** Form for a guarantor. $v holds values by column name. */
function guarantor_inputs(array $v = [], bool $pictures = true, string $photo = 'g_photo'): string
{
    $o = ''; foreach (GUARANTOR_FIELDS as $k => [$l, $max]) { $o .= $k === 'id_type' ? choice('g_id_type', $l, ['' => 'Choose'] + ID_TYPES, $v[$k] ?? '') : field('g_' . $k, $l, $v[$k] ?? '', str_contains($k, 'phone') ? 'tel' : 'text', ['maxlength' => $max]); }
    return '<div class="k-four">' . $o . ($pictures ? field($photo, 'Picture of the guarantor', '', 'file', ['accept' => 'image/png,image/jpeg', 'data-shrink' => 800], 'JPG or PNG, up to 2 MB') : '') . '</div>';
}
/** Reads and checks a guarantor. Returns the columns, or null when nothing was entered. */
function guarantor_values(?array $from = null): ?array
{
    $v = []; foreach (GUARANTOR_FIELDS as $k => [, $max]) { $v[$k] = input('g_' . $k, $max, $from) ?: null; } if (array_filter($v) === []) { return null; }
    need(mb_strlen((string) $v['full_name']) >= 3, 'Enter the guarantor\'s full name.'); $v['phone'] = parse_phone((string) $v['phone']); need($v['phone'] !== null, 'Enter a valid phone number for the guarantor.'); if ($v['alt_phone'] !== null) { $v['alt_phone'] = parse_phone($v['alt_phone']); need($v['alt_phone'] !== null, 'Enter a valid second phone number for the guarantor.'); }
    need($v['relationship'] !== null, 'Say how the guarantor is related to the customer.'); need($v['id_type'] !== null && isset(ID_TYPES[$v['id_type']]) && $v['id_number'] !== null, 'Enter the guarantor\'s ID type and ID number.'); $v['id_number'] = strtoupper(preg_replace('/\s+/', '', $v['id_number'])); need($v['id_type'] !== 'ghana_card' || preg_match('/^[A-Z]{3}-\d{9}-\d$/', $v['id_number']) === 1, 'The guarantor\'s Ghana Card number looks like GHA-123456789-0.');
    need($v['occupation'] !== null && $v['address'] !== null, 'Enter the guarantor\'s occupation and where they live.'); return $v;
}
/** Saves a guarantor of a customer. Returns the ID. */
function add_guarantor(int $t, int $customer, array $v, ?string $photo): int
{
    $own = one('SELECT phone, alt_phone FROM customers WHERE tenant_id = ? AND id = ?', [$t, $customer]); need(!in_array($v['phone'], [$own['phone'], $own['alt_phone']], true), 'The guarantor must be another person, with their own phone number.');
    need(one('SELECT id FROM customer_guarantors WHERE tenant_id = ? AND customer_id = ? AND is_active = 1 AND phone = ? LIMIT 1', [$t, $customer, $v['phone']]) === null, 'This guarantor is already recorded.'); $v = ['tenant_id' => $t, 'customer_id' => $customer, 'photo_path' => $photo, 'created_by' => (int) $GLOBALS['kudixAccount']['id']] + $v;
    q('INSERT INTO customer_guarantors (' . implode(', ', array_keys($v)) . ') VALUES (' . implode(',', array_fill(0, count($v), '?')) . ')', array_values($v)); return (int) $GLOBALS['db']->lastInsertId();
}
/** Round picture of a guarantor, or their initials. $kind is guarantor (of a customer) or loan_guarantor (on an application). */
function guarantor_face(array $g, string $kind = 'guarantor'): string 
{
    $url = 'download.php?type=' . $kind . '&amp;id=' . (int) $g['id']; $face = '<span class="k-face is-f' . crc32((string) $g['full_name']) % 5 . '" aria-hidden="true">' . e(initials((string) $g['full_name'])) . ($g['photo_path'] !== null ? '<img src="' . $url . '&amp;size=s" alt="" width="36" height="36" loading="lazy" decoding="async">' : '') . '</span>';
    return $g['photo_path'] !== null ? '<a href="' . $url . '" target="_blank" rel="noopener" aria-label="Picture of ' . e($g['full_name']) . '">' . $face . '</a>' : $face;
}

// Titles of people in Ghana, in groups for the list on the form.
const CUSTOMER_TITLES = [
    'Everyday' => ['Mr', 'Mrs', 'Ms', 'Miss', 'Master', 'Madam', 'Mx'],
    'Learned and professional' => ['Dr', 'Dr (Mrs)', 'Prof', 'Prof (Mrs)', 'Ing', 'Arc', 'Surv', 'Pharm', 'Nurse', 'Teacher', 'Lawyer', 'Barrister', 'Esq'],
    'Christian' => ['Rev', 'Rev Dr', 'Rev Mrs', 'Rev Fr', 'Rev Sr', 'Very Rev', 'Rt Rev', 'Most Rev', 'Pastor', 'Osofo', 'Osofo Maame', 'Bishop', 'Archbishop', 'Cardinal', 'Apostle', 'Prophet', 'Prophetess', 'Evangelist', 'Elder', 'Deacon', 'Deaconess', 'Catechist', 'Father', 'Brother', 'Sister'],
    'Muslim' => ['Alhaji', 'Hajia', 'Imam', 'Chief Imam', 'Sheikh', 'Mallam', 'Ustaz'],
    'Chiefs and elders' => ['Nana', 'Nii', 'Naa', 'Nene', 'Manye', 'Togbe', 'Torgbui', 'Mama', 'Ohemaa', 'Daasebre', 'Osabarima', 'Okyeame', 'Naba', 'Kuoro', 'Chief', 'Queen Mother', 'Opanyin', 'Obaapanyin'],
    'Public office' => ['Hon', 'Rt Hon', 'H.E.', 'Ambassador', 'Justice', 'Sir', 'Lady', 'Dame'],
    'Armed forces' => ['Gen', 'Lt Gen', 'Maj Gen', 'Brig Gen', 'Col', 'Lt Col', 'Maj', 'Capt', 'Lt', '2nd Lt', 'WO I', 'WO II', 'S/Sgt', 'Sgt', 'Cpl', 'L/Cpl', 'Pte', 'Commodore', 'Cdr', 'Air Cdre', 'Wg Cdr', 'Sqn Ldr', 'Flt Lt'],
    'Police and other services' => ['IGP', 'COP', 'DCOP', 'ACP', 'C/Supt', 'Supt', 'DSP', 'ASP', 'C/Insp', 'Insp', 'Const'],
];
/** A title as it stands in the list, whatever its capitals and full stops, or null when none is given. */
function customer_title(?string $typed): ?string
{
    if ($typed === null) { return null; } $plain = static fn(string $x): string => mb_strtolower((string) preg_replace('/[.\s]+/', '', $x));
    foreach (array_merge(...array_values(CUSTOMER_TITLES)) as $x) { if ($plain($x) === $plain($typed)) { return $x; } } throw new DomainException("Choose the title from the list. \"$typed\" is not in it.");
}
/** Reads and checks the form, or one row of an imported file. Returns [customers columns, individual or corporate columns]. */
function customer_values(string $type, ?array $from = null): array
{
    $v = static fn(string $k, int $max = 100): ?string => input($k, $max, $from) === '' ? null : input($k, $max, $from);
    $phone = static function (string $k, string $what) use ($v): ?string { $x = $v($k, 25); return $x === null ? null : (parse_phone($x) ?? (preg_match('/^\+[1-9]\d{7,14}$/', str_replace(' ', '', $x)) ? str_replace(' ', '', $x) : throw new DomainException("Enter a valid $what, for example 024 412 3456."))); };
    $date = static function (string $k, string $what) use ($v): ?string { $x = $v($k, 10); need($x === null || parse_date($x) !== null, "Enter a valid $what."); return $x; };
    $today = gmdate('Y-m-d'); $about = null;
    $main = ['phone' => $phone('phone', 'phone number'), 'alt_phone' => $phone('alt_phone', 'second phone number'), 'email' => $v('email', 190) === null ? null : mb_strtolower((string) $v('email', 190)), 'classification' => $v('classification', 60)];
    need($main['phone'] !== null, 'Enter a phone number.'); need($main['email'] === null || filter_var($main['email'], FILTER_VALIDATE_EMAIL) !== false, 'Enter a valid email address.');
    if ($type === 'individual') {
        $about = ['title' => customer_title($v('title', 20)), 'first_name' => $v('first_name', 80), 'middle_name' => $v('middle_name', 80), 'last_name' => $v('last_name', 80), 'gender' => $v('gender', 20), 'date_of_birth' => $date('date_of_birth', 'date of birth'), 'marital_status' => $v('marital_status', 30), 'nationality' => $v('nationality', 60), 'id_type' => $v('id_type', 40), 'id_number' => $v('id_number', 60),
            'id_issued_on' => $date('id_issued_on', 'issue date'), 'id_expires_on' => $date('id_expires_on', 'expiry date'), 'occupation' => $v('occupation'), 'employer' => $v('employer', 150), 'monthly_income' => null];
        need($about['first_name'] !== null && $about['last_name'] !== null, 'Enter the first name and the last name.'); need($about['date_of_birth'] === null || ($about['date_of_birth'] <= $today && $about['date_of_birth'] > '1900-01-01'), 'Check the date of birth.');
        if ($v('monthly_income', 20) !== null) { $about['monthly_income'] = parse_money((string) $v('monthly_income', 20)) ?? throw new DomainException('Enter the monthly income as an amount.'); }
        need(($about['id_type'] === null) === ($about['id_number'] === null), 'Enter both the ID type and the ID number.'); need($about['id_type'] === null || isset(ID_TYPES[$about['id_type']]), 'Choose an ID type.');
        if ($about['id_number'] !== null) { $about['id_number'] = strtoupper(preg_replace('/\s+/', '', $about['id_number'])); need($about['id_type'] !== 'ghana_card' || preg_match('/^[A-Z]{3}-\d{9}-\d$/', $about['id_number']) === 1, 'A Ghana Card number looks like GHA-123456789-0.'); }
        $main['display_name'] = trim(implode(' ', array_filter([$about['first_name'], $about['middle_name'], $about['last_name']])));
    } elseif ($type === 'corporate') {
        $about = ['registered_name' => $v('registered_name', 190), 'registration_number' => $v('registration_number', 60), 'tax_number' => $v('tax_number', 60), 'business_type' => $v('business_type', 80), 'industry' => $v('industry', 80), 'registered_on' => $date('registered_on', 'registration date'), 'contact_person' => $v('contact_person', 150), 'contact_phone' => $phone('contact_phone', 'contact phone number')];
        need($about['registered_name'] !== null, 'Enter the registered name.'); if ($about['registration_number'] !== null) { $about['registration_number'] = strtoupper(preg_replace('/\s+/', '', $about['registration_number'])); }
        $main['display_name'] = $about['registered_name'];
    } else { $main['display_name'] = $v('display_name', 190); need($main['display_name'] !== null && mb_strlen($main['display_name']) >= 3, 'Enter a name for the ' . $type . ' customer.'); }
    return [$main, $about];
}
/** Reads an address, or null when it is empty. */
function address_values(?array $from = null): ?array
{
    $a = []; foreach (['line1' => 255, 'landmark' => 255, 'city' => 80, 'district' => 80, 'region' => 80, 'ghanapost_gps' => 20] as $k => $max) { $a[$k] = input($k, $max, $from) ?: null; }
    if (array_filter($a) === []) { return null; }
    need($a['line1'] !== null, 'Enter the street or area of the address.'); if ($a['ghanapost_gps'] !== null) { $a['ghanapost_gps'] = strtoupper($a['ghanapost_gps']); need(preg_match('/^[A-Z][A-Z0-9]-\d{3,4}-\d{4}$/', $a['ghanapost_gps']) === 1, 'Enter a GhanaPost GPS address such as GA-183-8164.'); }
    return $a;
}
function customer_inputs(string $type, array $v): string
{
    $f = static fn(string $k, string $l, int $max = 100, string $kind = 'text', array $x = [], string $help = '') => field($k, $l, $v[$k] ?? '', $kind, ($kind === 'date' ? [] : ['maxlength' => $max]) + $x, $help);
    $phones = $f('phone', 'Phone', 25, 'tel', ['required' => true]) . $f('alt_phone', 'Second phone (optional)', 25, 'tel'); $email = $f('email', 'Email address (optional)', 190, 'email'); $class = $f('classification', 'Classification (optional)', 60, 'text', [], 'Your own grouping, such as Trader or Salaried');
    if ($type === 'individual') {
        // What is not needed stays folded away.
        $more = '<details class="k-extra"><summary>More details (optional)</summary><div class="k-four mt-2">' . $f('middle_name', 'Middle names', 80) . choice('marital_status', 'Marital status', ['' => 'Not given', 'single' => 'Single', 'married' => 'Married', 'divorced' => 'Divorced', 'widowed' => 'Widowed'], $v['marital_status'] ?? '') . $f('nationality', 'Nationality', 60) . $f('id_issued_on', 'ID issued on', 10, 'date') . $f('id_expires_on', 'ID expires on', 10, 'date') . $f('occupation', 'Occupation')
            . field('monthly_income', 'Monthly income', isset($v['monthly_income']) && is_numeric($v['monthly_income']) ? money($v['monthly_income']) : ($v['monthly_income'] ?? ''), 'text', ['inputmode' => 'decimal', 'maxlength' => 20]) . $f('employer', 'Employer or business', 150) . $class . '</div></details>';
        return form_part('Person', 'As written on the ID card', '<div class="k-four">' . choice('title', 'Title (optional)', ['' => 'Choose a title'] + array_map(static fn(array $x): array => array_combine($x, $x), CUSTOMER_TITLES), $v['title'] ?? '') . $f('first_name', 'First name', 80, 'text', ['required' => true]) . $f('last_name', 'Last name', 80, 'text', ['required' => true]) . $f('date_of_birth', 'Date of birth', 10, 'date') . choice('gender', 'Gender (optional)', ['' => 'Not given', 'female' => 'Female', 'male' => 'Male', 'other' => 'Other'], $v['gender'] ?? '')
            . choice('id_type', 'ID type', ['' => 'Not given yet'] + ID_TYPES, $v['id_type'] ?? '') . $f('id_number', 'ID number', 60, 'text', [], 'Ghana Card: GHA-123456789-0') . '</div>' . $more) . form_part('Contact', 'How we reach the customer', '<div class="k-four">' . $phones . $email . '</div>');
    }
    if ($type === 'corporate') {
        return form_part('Organisation', 'As written on the certificate', '<div class="k-four">' . $f('registered_name', 'Registered name', 190, 'text', ['required' => true]) . $f('registration_number', 'Registration number', 60) . $f('tax_number', 'Tax number (optional)', 60) . $f('business_type', 'Type of organisation (optional)', 80) . $f('industry', 'Industry (optional)', 80) . $f('registered_on', 'Registered on (optional)', 10, 'date') . $class . '</div>')
            . form_part('Contact', 'Who speaks for the organisation', '<div class="k-four">' . $phones . $f('contact_person', 'Contact person', 150) . $f('contact_phone', 'Contact person\'s phone', 25, 'tel') . $email . '</div>');
    }
    return form_part(CUSTOMER_TYPES[$type] . ' customer', $type === 'joint' ? 'Two or more people together' : 'People who save and borrow together', '<div class="k-four">' . $f('display_name', $type === 'joint' ? 'Name for this joint customer' : 'Group name', 190, 'text', ['required' => true], 'Register each member as an individual first. You add them on the next page.') . $class . '</div>') . form_part('Contact', 'How we reach them', '<div class="k-four">' . $phones . $email . '</div>');
}
/** The picture of a new customer, shown in the round frame as soon as it is chosen. A phone offers its camera too. */
function picture_part(string $type): string
{
    return form_part('Picture', $type === 'corporate' ? 'The logo, or a picture of the shop' : ($type === 'individual' ? 'The face of the customer' : 'All members together'), '<div class="k-pick"><span class="k-pick-face" aria-hidden="true"><i class="fa-solid fa-' . ['corporate' => 'building', 'individual' => 'user', 'group' => 'people-group'][$type === 'joint' ? 'group' : $type] . '"></i></span>'
        . field('photo', $type === 'corporate' ? 'Upload a logo or picture' : 'Upload a picture', '', 'file', ['accept' => 'image/png,image/jpeg', 'data-shrink' => 800], 'JPG or PNG, up to 2 MB. It is shown beside the name everywhere.') . '</div>');
}
/** One part of a long form: its name on the left, its boxes on the right in lines of four. */
function form_part(string $title, string $hint, string $boxes): string { return '<div class="k-part"><div class="k-part-name"><h2>' . e($title) . '</h2><p>' . e($hint) . '</p></div><div>' . $boxes . '</div></div>'; }
function address_inputs(array $v, bool $need = false): string
{
    $o = $more = ''; foreach (['line1' => ['Street or area', 255], 'city' => ['City or town (optional)', 80], 'ghanapost_gps' => ['GhanaPost GPS (optional)', 20], 'landmark' => ['Nearest landmark', 255], 'district' => ['District', 80], 'region' => ['Region', 80]] as $k => [$l, $max]) { $x = field($k, $l, $v[$k] ?? '', 'text', ['maxlength' => $max, 'required' => $need && $k === 'line1']); if (in_array($k, ['landmark', 'district', 'region'], true)) { $more .= $x; } else { $o .= $x; } }
    return '<div class="k-four">' . $o . '</div><details class="k-extra"><summary>Landmark, district and region (optional)</summary><div class="k-four mt-2">' . $more . '</div></details>';
}
/**
 * A phone number, an email address and an ID or registration number belong to one customer only.
 * People are compared with people, and groups and organisations with each other, because a group or a shop often uses the phone of its leader or owner.
 */
function only_one_customer(int $t, string $type, array $main, ?array $about, int $except = 0): void
{
    need($main['alt_phone'] === null || $main['alt_phone'] !== $main['phone'], 'The second phone number is the same as the first one. Leave it empty or enter another.'); $kind = $type === 'individual' ? "c.customer_type = 'individual'" : "c.customer_type <> 'individual'";
    $free = static function (string $what, string $where, array $p, string $join = '') use ($t, $except, $kind): void { $x = one("SELECT c.customer_number FROM customers c $join WHERE c.tenant_id = ? AND c.id <> ? AND $kind AND ($where) LIMIT 1", [$t, $except, ...$p]); need($x === null, "$what already belongs to customer " . ($x['customer_number'] ?? '') . '. Each customer needs their own.'); };
    foreach (array_filter([$main['phone'], $main['alt_phone']]) as $n) { $free("The phone number $n", 'c.phone = ? OR c.alt_phone = ?', [$n, $n]); }
    if ($main['email'] !== null) { $free('The email address ' . $main['email'], 'c.email = ?', [$main['email']]); }
    if (($about['id_number'] ?? null) !== null) { $free('That ID number', 'i.id_number = ?', [$about['id_number']], 'JOIN customer_individuals i ON i.tenant_id = c.tenant_id AND i.customer_id = c.id'); }
    if (($about['registration_number'] ?? null) !== null) { $free('That registration number', 'o.registration_number = ?', [$about['registration_number']], 'JOIN customer_corporates o ON o.tenant_id = c.tenant_id AND o.customer_id = c.id'); }
}
/** Customers who look like the same person or organisation. The match is by ID, phone, or name with date of birth. */
function possible_duplicates(int $t, array $main, ?array $about, int $except = 0): array
{
    $w = ['c.phone IN (?, ?)', 'c.alt_phone IN (?, ?)']; $p = [$main['phone'], $main['alt_phone'] ?? $main['phone'], $main['phone'], $main['alt_phone'] ?? $main['phone']];
    if (($about['id_number'] ?? null) !== null) { $w[] = 'i.id_number = ?'; $p[] = $about['id_number']; }
    if (($about['date_of_birth'] ?? null) !== null) { $w[] = '(i.first_name = ? AND i.last_name = ? AND i.date_of_birth = ?)'; array_push($p, $about['first_name'], $about['last_name'], $about['date_of_birth']); }
    if (isset($about['registered_name'])) { $w[] = 'o.registered_name = ?'; $p[] = $about['registered_name']; if ($about['registration_number'] !== null) { $w[] = 'o.registration_number = ?'; $p[] = $about['registration_number']; } }
    return q('SELECT c.id, c.customer_number, c.display_name, c.phone, c.status, c.branch_id, b.name AS branch, i.id_number, o.registration_number FROM customers c JOIN branches b ON b.tenant_id = c.tenant_id AND b.id = c.branch_id LEFT JOIN customer_individuals i ON i.tenant_id = c.tenant_id AND i.customer_id = c.id LEFT JOIN customer_corporates o ON o.tenant_id = c.tenant_id AND o.customer_id = c.id WHERE c.tenant_id = ? AND c.id <> ? AND (' . implode(' OR ', $w) . ') ORDER BY c.id LIMIT 6', [$t, $except, ...$p])->fetchAll();
}
/** What is still missing before KYC can be submitted. */
function kyc_missing(int $t, array $c): array
{
    $id = (int) $c['id']; $m = []; $has = static fn(string $sql) => one($sql . ' LIMIT 1', [$t, $id]) !== null;
    if ($c['customer_type'] === 'individual') {
        $i = one('SELECT * FROM customer_individuals WHERE tenant_id = ? AND customer_id = ?', [$t, $id]);
        if ($i['date_of_birth'] === null) { $m[] = 'Date of birth'; } if ($i['id_number'] === null) { $m[] = 'ID type and number'; } elseif ($i['id_expires_on'] !== null && $i['id_expires_on'] < gmdate('Y-m-d')) { $m[] = 'An ID that has not expired'; }
        if (!$has("SELECT id FROM customer_contacts WHERE tenant_id = ? AND customer_id = ? AND contact_type = 'next_of_kin'")) { $m[] = 'Next of kin'; }
    } elseif ($c['customer_type'] === 'corporate') { $o = one('SELECT * FROM customer_corporates WHERE tenant_id = ? AND customer_id = ?', [$t, $id]); if ($o['registration_number'] === null) { $m[] = 'Registration number'; } if ($o['contact_person'] === null) { $m[] = 'Contact person'; } }
    else {
        $n = (int) q('SELECT COUNT(*) FROM customer_members WHERE tenant_id = ? AND customer_id = ? AND left_on IS NULL', [$t, $id])->fetchColumn(); if ($n < 2) { $m[] = 'At least two members'; }
        if ((int) q("SELECT COUNT(*) FROM customer_members m JOIN customers c ON c.tenant_id = m.tenant_id AND c.id = m.member_customer_id WHERE m.tenant_id = ? AND m.customer_id = ? AND m.left_on IS NULL AND c.kyc_status <> 'approved'", [$t, $id])->fetchColumn() > 0) { $m[] = 'Approved KYC for every member'; }
    }
    if (!$has('SELECT id FROM customer_addresses WHERE tenant_id = ? AND customer_id = ?')) { $m[] = 'Address'; }
    if (in_array($c['customer_type'], ['individual', 'corporate'], true) && !$has("SELECT id FROM customer_documents WHERE tenant_id = ? AND customer_id = ? AND status IN ('pending','approved') AND (expires_on IS NULL OR expires_on >= UTC_DATE())")) { $m[] = 'At least one document'; }
    $x = one("SELECT granted FROM customer_consents WHERE tenant_id = ? AND customer_id = ? AND consent_type = 'data_processing' ORDER BY id DESC LIMIT 1", [$t, $id]); if ($x === null || !$x['granted']) { $m[] = 'Consent to keep and use personal data'; }
    return $m;
}
/** Reads the next of kin as [name, relationship, phone], or null when none is given. */
function kin_values(?array $from = null): ?array
{
    $name = input('kin_name', 150, $from); $phone = input('kin_phone', 25, $from); if ($name === '' && $phone === '') { return null; }
    $phone = parse_phone($phone); need($name !== '' && $phone !== null, 'Enter the next of kin\'s name and a valid phone number.'); return [$name, input('kin_relationship', 60, $from) ?: null, $phone];
}
/** Registers one customer whose values are already checked. Call inside attempt(), after lock_tenant() and need_capacity(). $consent is where the customer agreed, or null. $similar holds the numbers of similar customers that a person looked at. */
function create_customer(int $t, array $day, int $branch, string $type, array $main, ?array $about, ?array $address, ?array $kin, ?string $consent, ?int $officer, array $similar, bool $sms = false, ?int $area = null): int
{
    only_one_customer($t, $type, $main, $about); $me = (int) $GLOBALS['kudixAccount']['id']; $add = static function (string $table, array $row): int { q("INSERT INTO $table (" . implode(', ', array_keys($row)) . ') VALUES (' . implode(',', array_fill(0, count($row), '?')) . ')', array_values($row)); return (int) $GLOBALS['db']->lastInsertId(); };
    $number = tenant_number($t, 'customer', 'C', 7); $id = $add('customers', ['tenant_id' => $t, 'branch_id' => $branch, 'customer_number' => $number, 'customer_type' => $type, 'joined_on' => $day['business_date'], 'created_by' => $me, 'assigned_officer_id' => $officer, 'area_id' => $area] + $main); open_customer_accounts($t, $day, $id, $branch, $main['display_name']);
    if ($about !== null) { $add($type === 'individual' ? 'customer_individuals' : 'customer_corporates', ['tenant_id' => $t, 'customer_id' => $id] + $about); }
    if ($address !== null) { $add('customer_addresses', ['tenant_id' => $t, 'customer_id' => $id, 'address_type' => $type === 'corporate' ? 'business' : 'residential', 'is_primary' => 1] + $address); }
    if ($kin !== null) { $add('customer_contacts', ['tenant_id' => $t, 'customer_id' => $id, 'contact_type' => 'next_of_kin', 'full_name' => $kin[0], 'relationship' => $kin[1], 'phone' => $kin[2]]); }
    if ($consent !== null) { $add('customer_consents', ['tenant_id' => $t, 'customer_id' => $id, 'consent_type' => 'data_processing', 'granted' => 1, 'channel' => $consent, 'recorded_by' => $me]); }
    if ($sms) { $add('customer_consents', ['tenant_id' => $t, 'customer_id' => $id, 'consent_type' => 'sms', 'granted' => 1, 'channel' => $consent ?? 'registration form', 'recorded_by' => $me]); }
    audit('customer.created', 'success', ['branch_id' => $branch, 'target_type' => 'customer', 'target_id' => $id, 'after' => ['number' => $number, 'name' => $main['display_name'], 'type' => $type, 'similar_customers_checked' => $similar]]);
    return $id;
}
function customer_photo(array $c): string { return $c['photo_path'] !== null ? '<img class="k-photo" src="download.php?type=customer_photo&amp;id=' . $c['id'] . '&amp;v=' . substr(md5($c['photo_path']), 0, 8) . '" alt="Photo of ' . e($c['display_name']) . '">' : '<div class="k-photo k-photo-none" aria-hidden="true"><i class="fa-solid fa-' . (in_array($c['customer_type'] ?? '', ['group', 'joint'], true) ? 'people-group' : 'user') . '"></i></div>'; }

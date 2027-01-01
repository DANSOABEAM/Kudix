// Emails from KUDIX to an institution, at the address in its record.
//
//  * An email is written in the same transaction as the event, so it exists only when the event was saved. The messages job sends it.
//  * It never holds a password, a code, a link that lets someone sign in, or a record of a customer.
//  * The dedupe key makes a repeated event write its email once.

// Groups that the platform team can switch off under Emails to institutions.
const INSTITUTION_GROUPS = ['plan' => 'Plan, invoices and payments', 'account' => 'The account: opened, changed, suspended or archived', 'support' => 'Support tickets and support access', 'news' => 'Announcements', 'staff' => 'Changes to staff, roles and connections inside the institution'];
// Event => [group, subject, text]. Every text may also use {name} and {code}.
const INSTITUTION_EVENTS = [
    'account.created' => ['account', 'Welcome to KUDIX', "{name} now has an account in KUDIX MICRO BANKING.\n\nInstitution code: {code}\nPlan: {plan}\nAdministrator: {admin}\n\n{period}The administrator chooses a password from an invitation link and can then sign in."],
    'account.updated' => ['account', 'Your institution details were changed', "KUDIX changed these details of your institution: {what}."],
    'account.refused' => ['account', 'A change you asked for was not approved', "KUDIX did not approve this change to your institution: {what}.\n\nReason: {reason}"],
    'account.email' => ['account', 'Your KUDIX email address was changed', "Emails from KUDIX about {name} now go to {email}. This address no longer receives them."],
    'account.invited' => ['account', 'New invitation for an administrator', "KUDIX made a new invitation link for {admin}, an administrator of your institution. Older links no longer work."],
    'account.suspend' => ['account', 'Your KUDIX account is suspended', "KUDIX suspended the account of your institution. Nobody can sign in until it is active again. All records are kept.\n\nReason: {reason}"],
    'account.reactivate' => ['account', 'Your KUDIX account is active again', "The account of your institution was reactivated. Staff can sign in again.\n\nNote: {reason}"],
    'account.archive' => ['account', 'Your KUDIX account is archived', "The account of your institution was closed and archived. Nobody can sign in. The records are kept.\n\nReason: {reason}"],
    'account.restore' => ['account', 'Your KUDIX account was restored', "The account of your institution was taken out of the archive. It stays suspended until KUDIX reactivates it.\n\nNote: {reason}"],
    'plan.changed' => ['plan', 'Your KUDIX plan was changed', "Your plan is now {plan}, {price} {cycle}. Its limits apply from today and its price from the next invoice.\n\nThe plan before was {old}."],
    'plan.invoice' => ['plan', 'KUDIX invoice {number}', "Invoice {number} is ready.\n\nAmount: {amount}\nPeriod: {from} to {to}\nDue on: {due}{how}"],
    'plan.void' => ['plan', 'KUDIX invoice {number} was cancelled', "Invoice {number} was cancelled. Nothing has to be paid on it."],
    'plan.paid' => ['plan', 'Payment received for invoice {number}', "Thank you. We recorded your payment.\n\nInvoice: {number}\nAmount: {amount}\nPaid on: {paid}\nReference: {reference}\n\n{left}"],
    'plan.reversed' => ['plan', 'A payment on invoice {number} was reversed', "The payment of {amount} on invoice {number} was reversed. Still to pay: {left}.\n\nReason: {reason}"],
    'plan.ending' => ['plan', 'Your KUDIX subscription ends on {end}', "{which} ends on {end}. Please pay the invoice before then, so that work can go on without a break."],
    'plan.grace' => ['plan', 'Your KUDIX subscription is unpaid', "Your subscription ended on {end} and is unpaid. You can go on working until {last}. After that, records can be read but nothing new can be entered."],
    'plan.read_only' => ['plan', 'Your KUDIX account is now read-only', "Your subscription ended on {end} and the extra days are over. Records can be read, but nothing new can be entered. Paying the invoice restores full access at once."],
    'plan.cancelled' => ['plan', 'Your KUDIX subscription will end', "Your subscription was cancelled. You can use KUDIX until {end}. After that, records can be read but nothing new can be entered.\n\nReason: {reason}"],
    'plan.resumed' => ['plan', 'Your KUDIX subscription continues', "The cancellation of your subscription was taken back. It renews as before. The current period ends on {end}."],
    'plan.ended' => ['plan', 'Your KUDIX subscription has ended', "Your subscription ended on {end}, as it was cancelled. Records can be read, but nothing new can be entered."],
    'support.reply' => ['support', 'KUDIX answered ticket {ticket}', "There is a new answer to your ticket {ticket}, {subject}. Its status is {status}.\n\nRead and answer it in KUDIX under Support."],
    'support.status' => ['support', 'Ticket {ticket} is {status}', "Your ticket {ticket}, {subject}, is now {status}."],
    'support.asked' => ['support', 'KUDIX asks to look at your records', "{who} of KUDIX asks for read-only access to your records for {hours}.\n\nWhat they want to see: {areas}\nReason: {reason}\n\nNothing is open yet. Your administrator can approve or refuse it in KUDIX under Support."],
    'support.approve' => ['support', 'Support access was approved', "{who} approved read-only access to your records for the KUDIX team, for {hours}. It ends by itself. You can end it earlier in KUDIX under Support."],
    'support.deny' => ['support', 'Support access was refused', "{who} refused the request of the KUDIX team to see your records. Nothing was opened."],
    'support.end' => ['support', 'Support access has ended', "The KUDIX team can no longer see your records. {who} ended the access."],
    'support.expired' => ['support', 'Support access has ended', "The time for support access is over. The KUDIX team can no longer see your records."],
    'news.announcement' => ['news', '{title}', '{text}'],
    'staff.changed' => ['staff', 'Staff of your institution: a change', "{who} {what}."],
    'staff.connection' => ['staff', 'A connection of your institution was changed', "{who} {what}."],
];

/**
 * Queues an email to the institution. $to is only for another address than the one in its record, and $due for a later time (UTC).
 * Returns false when the group is switched off, there is no address, or the same email was queued before.
 */
function tell_institution(int $t, string $event, array $vars = [], ?string $key = null, ?string $to = null, ?string $due = null): bool
{
    static $off = null; $off ??= explode(',', (string) q("SELECT setting_value FROM platform_settings WHERE setting_key = 'institution_emails_off'")->fetchColumn());
    [$group, $subject, $text] = INSTITUTION_EVENTS[$event]; if (in_array($group, $off, true)) { return false; }
    $n = one('SELECT code, name, email FROM tenants WHERE id = ?', [$t]); $to ??= (string) ($n['email'] ?? ''); if (filter_var($to, FILTER_VALIDATE_EMAIL) === false) { return false; }
    $r = []; foreach ($vars + ['name' => $n['name'], 'code' => $n['code']] as $k => $v) { $r['{' . $k . '}'] = trim((string) $v, "\r\0"); }
    $body = "Dear {$n['name']},\n\n" . trim(strtr($text, $r)) . ($event === 'news.announcement' ? '' : "\n\nIf you did not expect this, contact KUDIX.") . "\n\nKUDIX MICRO BANKING\n" . rtrim((string) $GLOBALS['config']['app_url'], '/') . "/tenant/login.php\nInstitution code: {$n['code']}\n\nThis email went to the address in your institution's record.";
    try { return q('INSERT INTO institution_emails (tenant_id, event_code, recipient, subject, body, due_at, next_attempt_at, dedupe_key) VALUES (?,?,?,?,?, COALESCE(?, UTC_TIMESTAMP()), COALESCE(?, UTC_TIMESTAMP()), ?) ON DUPLICATE KEY UPDATE id = id', [$t, $event, $to, mb_substr(trim(preg_replace('/\s+/', ' ', strtr($subject, $r))), 0, 190), $body, $due, $due, $key === null ? null : substr("$event:$key", 0, 120)])->rowCount() === 1; }
    // The table came with schema 1.2.0. Until the database is upgraded, the work itself must go on.
    catch (PDOException $x) { if ($x->getCode() !== '42S02') { throw $x; } kudix_log('warning', "No email about $event: the database must be upgraded to 1.2.0"); return false; }
}
/** A date in words for an email, the same for every institution. */
function long_date(?string $d): string { return $d === null || $d === '' ? '-' : (new DateTimeImmutable($d))->format('j F Y'); }
/** Tells an institution what one of its own people changed in access or connections. */
function tell_own(int $t, string $event, string $what): void { tell_institution($t, $event, ['who' => $GLOBALS['kudixAccount']['full_name'] ?? 'KUDIX', 'what' => $what]); }

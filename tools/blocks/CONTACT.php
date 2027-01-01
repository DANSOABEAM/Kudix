// Messages from the contact form of the public page: what they may be about, and sending them on to the KUDIX team by email.

const CONTACT_TOPICS = ['demo' => 'KUDIX for my institution', 'price' => 'Prices and plans', 'help' => 'Help with KUDIX', 'other' => 'Something else'];

/** The address that receives the messages, as the Super Admin entered it under Contact messages. Empty until then. */
function contact_address(): string { $v = q("SELECT setting_value FROM platform_settings WHERE setting_key = 'contact_email'")->fetchColumn(); return is_string($v) && filter_var($v, FILTER_VALIDATE_EMAIL) !== false ? $v : ''; }
/** Emails the messages that wait. Without an address or a mail server they simply go on waiting. Returns [sent, not sent]. */
function send_contact_messages(int $seconds, int $most = 50): array
{
    if ((int) q("SELECT GET_LOCK(CONCAT('kudix_contact_messages_', MD5(DATABASE())), 0)")->fetchColumn() !== 1) { return [0, 0]; }
    $began = time(); $done = $failed = 0;
    try {
        // An email whose sending was interrupted may have arrived, so it is never sent again by itself.
        q("UPDATE contact_messages SET mail_status = 'failed', server_answer = 'Sending was interrupted. It may have arrived.' WHERE mail_status = 'sending' AND updated_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 10 MINUTE)");
        $to = contact_address(); $server = $to === '' ? null : mail_server(); if ($server === null) { return [0, 0]; }
        foreach (q("SELECT id FROM contact_messages WHERE mail_status = 'waiting' AND next_attempt_at <= UTC_TIMESTAMP() ORDER BY next_attempt_at, id LIMIT $most")->fetchAll(PDO::FETCH_COLUMN) as $id) {
            if (time() - $began > $seconds) { break; } if (q("UPDATE contact_messages SET mail_status = 'sending', mail_attempts = mail_attempts + 1 WHERE id = ? AND mail_status = 'waiting'", [$id])->rowCount() !== 1) { continue; }
            $m = one('SELECT * FROM contact_messages WHERE id = ?', [$id]); if ($m === null) { continue; }
            $body = "Someone wrote to KUDIX with the contact form.\n\nName: {$m['name']}\n" . ($m['institution'] !== null ? "Institution: {$m['institution']}\n" : '') . ($m['email'] !== null ? "Email: {$m['email']}\n" : '') . ($m['phone'] !== null ? "Phone: {$m['phone']}\n" : '') . 'About: ' . (CONTACT_TOPICS[$m['topic']] ?? $m['topic']) . "\nReceived: " . $m['created_at'] . " UTC\n\n{$m['message']}\n\n--\n" . ($m['email'] !== null ? 'Answer this email to write to the person.' : 'This person left no email address. Please call them.') . ' KUDIX did not check who they are.';
            [$ok, $said, $again] = smtp_send($server, $to, 'KUDIX contact: ' . $m['name'] . ($m['institution'] !== null ? ', ' . $m['institution'] : ''), $body, "kudix-contact-$id", false, (string) $m['email']);
            if ($ok) { q("UPDATE contact_messages SET mail_status = 'sent', server_answer = ?, sent_to = ?, sent_at = UTC_TIMESTAMP() WHERE id = ?", [mb_substr($said, 0, 500), $to, $id]); $done++; continue; }
            $try = (int) $m['mail_attempts']; q('UPDATE contact_messages SET mail_status = ?, next_attempt_at = DATE_ADD(UTC_TIMESTAMP(), INTERVAL ? MINUTE), server_answer = ? WHERE id = ?', [$again && $try < 8 ? 'waiting' : 'failed', [1, 5, 30, 120, 360, 720, 1440, 1440][min($try, 8) - 1], mb_substr($said, 0, 500), $id]); $failed++;
        }
    } catch (PDOException $x) { if ($x->getCode() !== '42S02') { throw $x; } } // the database has not been upgraded to 1.7.3 yet
    finally { q("SELECT RELEASE_LOCK(CONCAT('kudix_contact_messages_', MD5(DATABASE())))"); }
    return [$done, $failed];
}

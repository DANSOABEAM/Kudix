// Sends waiting emails to institutions. Used by the messages job, and by the button under Emails to institutions.

/** Stops after $seconds. Returns [sent, not sent, true when another run is busy]. */
function send_institution_emails(int $seconds, int $most = 300): array
{
    if ((int) q("SELECT GET_LOCK(CONCAT('kudix_institution_emails_', MD5(DATABASE())), 0)")->fetchColumn() !== 1) { return [0, 0, true]; }
    $began = time(); $done = $failed = 0;
    try {
        $server = mail_server(); $keep = $server === null && !$GLOBALS['isProduction'];
        // An email whose sending was interrupted may have arrived, so it is never sent again by itself.
        q("UPDATE institution_emails SET status = 'failed', server_answer = 'Sending was interrupted. It may have arrived.' WHERE status = 'sending' AND updated_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 10 MINUTE)");
        q("UPDATE institution_emails SET status = 'failed', server_answer = COALESCE(server_answer, 'It waited for more than three days.') WHERE status = 'queued' AND due_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 3 DAY)");
        if ($server === null && !$keep) { return [0, 0, false]; } // they wait until a mail server is set up
        foreach (q("SELECT id FROM institution_emails WHERE status = 'queued' AND next_attempt_at <= UTC_TIMESTAMP() ORDER BY next_attempt_at, id LIMIT $most")->fetchAll(PDO::FETCH_COLUMN) as $id) {
            if (time() - $began > $seconds) { break; } if (q("UPDATE institution_emails SET status = 'sending', attempts = attempts + 1 WHERE id = ? AND status = 'queued'", [$id])->rowCount() !== 1) { continue; } $m = one('SELECT * FROM institution_emails WHERE id = ?', [$id]);
            try {
                if ($keep) { $ok = send_account_message($m['recipient'], $m['subject'], $m['body']); q('UPDATE institution_emails SET status = ?, server_answer = ?, sent_at = ? WHERE id = ?', [$ok ? 'saved' : 'failed', $ok ? 'No mail server is set up, so it was only saved in the private outbox folder.' : 'The private outbox folder could not be written.', $ok ? gmdate('Y-m-d H:i:s') : null, $id]); $ok ? $done++ : $failed++; continue; }
                [$ok, $said, $again] = smtp_send($server, $m['recipient'], $m['subject'], $m['body'], "kudix-institution-$id");
                if ($ok) { q("UPDATE institution_emails SET status = 'sent', server_answer = ?, sent_at = UTC_TIMESTAMP() WHERE id = ?", [mb_substr($said, 0, 500), $id]); $done++; continue; }
                $try = (int) $m['attempts']; q('UPDATE institution_emails SET status = ?, next_attempt_at = DATE_ADD(UTC_TIMESTAMP(), INTERVAL ? MINUTE), server_answer = ? WHERE id = ?', [$again && $try < 5 ? 'queued' : 'failed', [1, 5, 30, 120, 360][min($try, 5) - 1], mb_substr($said, 0, 500), $id]); $failed++;
            } catch (Throwable $x) { $failed++; kudix_log('error', "Institution email $id: " . get_class($x) . ': ' . $x->getMessage()); }
        }
    } catch (PDOException $x) { if ($x->getCode() !== '42S02') { throw $x; } } // the database has not been upgraded to 1.2.0 yet
    finally { q("SELECT RELEASE_LOCK(CONCAT('kudix_institution_emails_', MD5(DATABASE())))"); }
    return [$done, $failed, false];
}

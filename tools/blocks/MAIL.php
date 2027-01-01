// Email through a mail server (SMTP), without other software.

/** Sends one plain-text email. $s: host, port, security (tls, ssl or none), username, password, from, from_name. $reply is the address that an answer goes to, when it is not the sender's. Returns [sent, what the server said, worth trying again]. */
function smtp_send(array $s, string $to, string $subject, string $body, string $id = '', bool $testOnly = false, string $reply = ''): array
{
    $line = static fn(string $v): string => trim(str_replace(["\r", "\n", "\0"], ' ', $v)); $host = (string) ($s['host'] ?? ''); $port = (int) ($s['port'] ?? 0); $mode = $s['security'] ?? 'tls'; $from = (string) ($s['from'] ?? '');
    if (filter_var($to, FILTER_VALIDATE_EMAIL) === false || filter_var($from, FILTER_VALIDATE_EMAIL) === false) { return [false, 'The sender or receiver address is not valid.', false]; }
    $local = !$GLOBALS['isProduction'] && !empty($GLOBALS['config']['allow_local_providers']) && $host === '127.0.0.1'; if (!$local && (!in_array($port, [25, 465, 587, 2525], true) || ($mode === 'none' && ($s['username'] ?? '') !== ''))) { return [false, 'Use port 465, 587, 2525 or 25, and tls or ssl when you sign in.', false]; }
    $all = filter_var($host, FILTER_VALIDATE_IP) ? [$host] : (gethostbynamel($host) ?: []); if ($all === []) { return [false, "The mail server $host was not found.", true]; }
    foreach ($all as $ip) { if (!$local && (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false || preg_match('/^(100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::ffff:|64:ff9b:)/i', $ip) === 1)) { return [false, "The mail server $host is not a public internet address.", false]; } }
    $safe = ['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => $host, 'SNI_enabled' => true, 'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT]; if ((string) ini_get('openssl.cafile') === '' && (string) ini_get('curl.cainfo') !== '') { $safe['cafile'] = (string) ini_get('curl.cainfo'); }
    $c = @stream_socket_client(($mode === 'ssl' ? 'ssl://' : 'tcp://') . $all[0] . ':' . $port, $no, $why, 10, STREAM_CLIENT_CONNECT, stream_context_create(['ssl' => $safe])); if ($c === false) { return [false, 'The mail server could not be reached: ' . $line((string) $why), true]; } stream_set_timeout($c, 20); $asked = false;
    $read = static function () use ($c): array { $text = ''; do { $l = fgets($c, 2048); if ($l === false) { return [0, 'The mail server stopped answering.']; } $text .= $l; } while (isset($l[3]) && $l[3] === '-' && strlen($text) < 65536); return [(int) substr($text, 0, 3), trim(preg_replace('/\s+/', ' ', $text))]; };
    $say = static function (string $v) use ($c, $read): array { @fwrite($c, $v . "\r\n"); return $read(); };
    $end = static function (bool $ok, string $said, bool $again) use ($c, $line): array { @fwrite($c, "QUIT\r\n"); fclose($c); return [$ok, mb_substr($line($said), 0, 300), $again]; };
    [$n, $said] = $read(); if ($n !== 220) { return $end(false, $said, true); } $me = preg_replace('/[^A-Za-z0-9.-]/', '', (string) (parse_url((string) ($GLOBALS['config']['app_url'] ?? ''), PHP_URL_HOST) ?: 'localhost')); [$n, $can] = $say("EHLO $me"); if ($n !== 250) { return $end(false, $can, true); }
    if ($mode === 'tls') { [$n, $said] = $say('STARTTLS'); if ($n !== 220 || @stream_socket_enable_crypto($c, true, $safe['crypto_method']) !== true) { return $end(false, 'The mail server did not start a secure connection.', false); } [$n, $can] = $say("EHLO $me"); }
    if (($s['username'] ?? '') !== '') {
        if (preg_match('/AUTH[ =][^\r\n]*\bPLAIN\b/i', $can)) { [$n, $said] = $say('AUTH PLAIN ' . base64_encode("\0" . $s['username'] . "\0" . ($s['password'] ?? ''))); }
        else { [$n, $said] = $say('AUTH LOGIN'); if ($n === 334) { [$n, $said] = $say(base64_encode($s['username'])); } if ($n === 334) { [$n, $said] = $say(base64_encode((string) ($s['password'] ?? ''))); } }
        if ($n !== 235) { return $end(false, "The mail server refused the username or password (answer $n).", $n === 0 || ($n >= 400 && $n < 500)); }
    }
    if ($testOnly) { return $end(true, 'The mail server accepted the connection' . (($s['username'] ?? '') !== '' ? ' and the sign-in.' : '.'), false); }
    [$n, $said] = $say("MAIL FROM:<$from>"); if ($n !== 250) { return $end(false, $said, $n < 500); } [$n, $said] = $say("RCPT TO:<$to>"); if ($n !== 250 && $n !== 251) { return $end(false, $said, $n < 500); } [$n, $said] = $say('DATA'); if ($n !== 354) { return $end(false, $said, $n < 500); }
    $word = static fn(string $v): string => preg_match('/^[\x20-\x7e]*$/', $v = $line($v)) ? $v : implode("\r\n ", array_map(static fn($p) => '=?UTF-8?B?' . base64_encode($p) . '?=', mb_str_split($v, 14))); $name = $line((string) ($s['from_name'] ?? ''));
    $mail = 'Date: ' . gmdate('D, d M Y H:i:s') . " +0000\r\nFrom: " . ($name !== '' ? (preg_match('/^[\x20-\x7e]*$/', $name) ? '"' . addcslashes($name, '"\\') . '"' : $word($name)) . ' ' : '') . "<$from>\r\n" . (filter_var($reply, FILTER_VALIDATE_EMAIL) !== false ? "Reply-To: <$reply>\r\n" : '') . "To: <$to>\r\nSubject: " . $word($subject) . "\r\nMessage-ID: <" . ($id !== '' ? preg_replace('/[^A-Za-z0-9.-]/', '', $id) : bin2hex(random_bytes(12))) . '@' . substr((string) strrchr($from, '@'), 1) . ">\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" . chunk_split(base64_encode($body), 76, "\r\n");
    [$n, $said] = $say(preg_replace('/^\./m', '..', rtrim($mail, "\r\n")) . "\r\n."); return $end($n === 250, $said, $n >= 400 && $n < 500);
}
/** The platform's mail server: from the private configuration file, or as the platform team saved it (encrypted) under Emails to institutions. */
function mail_server(): ?array
{
    $s = $GLOBALS['config']['mail'] ?? null; if (is_array($s) && !empty($s['host'])) { return $s; }
    $v = q("SELECT setting_value FROM platform_settings WHERE setting_key = 'mail_server'")->fetchColumn(); if (!is_string($v) || $v === '') { return null; }
    try { $s = json_decode(decrypt_secret($v, 'platform_mail'), true); } catch (Throwable) { kudix_log('error', 'The saved mail server can no longer be read. Enter it again.'); return null; }
    return is_array($s) && !empty($s['host']) ? $s : null;
}
/** Sends a sign-in or password email. It uses the platform's mail server. In development without one, it is written to the private outbox instead. */
function send_account_message(string $to, string $subject, string $body): bool
{
    $s = mail_server();
    if ($s !== null) { [$ok, $said] = smtp_send($s, $to, $subject, $body); if (!$ok) { kudix_log('error', "Email not sent ($subject): $said"); } return $ok; }
    if ($GLOBALS['isProduction']) { kudix_log('warning', "Email is not configured; message not sent: $subject"); return false; }
    $dir = KUDIX_PRIVATE_DIR . '/outbox'; if (!is_dir($dir)) { mkdir($dir, 0700, true); }
    return file_put_contents($dir . '/' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(4)) . '.txt', "To: $to\nSubject: $subject\n\n$body\n") !== false;
}
/** Sends the browser to a page first and works afterwards, so that how long it takes tells an outsider nothing. */
function answer_then(string $page, callable $work): never
{
    session_write_close(); ignore_user_abort(true); set_time_limit(90); while (ob_get_level() > 0) { ob_end_clean(); } header('Location: ' . $page, true, 303); header('Content-Length: 0'); header('Connection: close');
    if (function_exists('fastcgi_finish_request')) { fastcgi_finish_request(); } else { flush(); } $work(); exit;
}

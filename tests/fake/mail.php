<?php
// A stand-in mail server that keeps what it receives. Only the tests start it. Usage: php mail.php PORT FOLDER
declare(strict_types=1);
if (PHP_SAPI !== 'cli' || !isset($argv[2])) { http_response_code(404); exit; }
$s = stream_socket_server("tcp://127.0.0.1:$argv[1]"); $n = 0;
while (true) {
    $c = @stream_socket_accept($s, 600); if ($c === false) { exit; } stream_set_timeout($c, 5); $say = static function (string $l) use ($c): void { @fwrite($c, "$l\r\n"); }; $say('220 test'); $mail = '';
    while (($l = fgets($c)) !== false) {
        $w = strtoupper(substr($l, 0, 4)); if ($w === 'EHLO') { $say('250-test'); $say('250 AUTH PLAIN LOGIN'); } elseif ($w === 'AUTH') { $say(trim(substr($l, 10)) === base64_encode("\0kudix\0mail-secret") ? '235 ok' : '535 bad password'); }
        elseif ($w === 'MAIL') { $say('250 ok'); } elseif ($w === 'RCPT') { $say(str_contains($l, 'refused@') ? '550 no such person' : (str_contains($l, 'later@') ? '451 try later' : '250 ok')); }
        elseif ($w === 'DATA') { $say('354 go'); while (($l = fgets($c)) !== false && rtrim($l) !== '.') { $mail .= $l; } file_put_contents("$argv[2]/mail" . ++$n . '.txt', $mail); $mail = ''; $say('250 kept'); } elseif ($w === 'QUIT') { $say('221 bye'); break; } else { $say('250 ok'); }
    } fclose($c);
}

<?php
// Two more servers and a way to send many requests at the same time. Needs bank.php. Not part of the application.
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
foreach ([2, 3] as $n) { $s = stream_socket_server('tcp://127.0.0.1:0'); $port = (int) substr(strrchr(stream_socket_get_name($s, false), ':'), 1); fclose($s); $urls[$n] = "http://127.0.0.1:$port"; $servers[$n] = proc_open([PHP_BINARY, '-d', 'extension=gd', '-S', "127.0.0.1:$port", '-t', $root], [0 => ['pipe', 'r'], 1 => ['file', "$dir/server$n.txt", 'w'], 2 => ['file', "$dir/server$n.txt", 'a']], $p1); for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) { usleep(100000); } }
/** Signs one person in on each server and returns [cookie, form token] for each. */
$lanes = static function (string $user, string $code) use ($urls, $strong): array { $r = []; foreach ($urls as $n => $u) { $x = new Browser($u); $x->post('/tenant/login.php', ['step' => 'password', 'code' => $code, 'username' => $user, 'password' => $strong]); $x->get('/tenant/notifications.php'); if (!preg_match('/name="csrf" value="([a-f0-9]+)"/', $x->body, $m)) { $x->get('/tenant/dashboard.php'); preg_match('/name="csrf" value="([a-f0-9]+)"/', $x->body, $m); } $line = ''; foreach (curl_getinfo((fn() => $this->ch)->call($x), CURLINFO_COOKIELIST) as $l) { $p = explode("\t", $l); $line .= ($line === '' ? '' : '; ') . "$p[5]=$p[6]"; } $r[$n] = [$line, $m[1] ?? '']; } return $r; };
/** Sends many requests, a few at a time. A job is [path, form or null]; $see gets the job, status and page. */
$crawl = static function (array $lanes, array $jobs, callable $see, bool $token = true) use ($urls): int {
    $mh = curl_multi_init(); $free = array_keys($lanes); $busy = []; $n = 0;
    while ($jobs !== [] || $busy !== []) {
        while ($free !== [] && $jobs !== []) { $lane = array_pop($free); $j = array_shift($jobs); $c = curl_init($urls[$lane] . $j[0]); curl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_COOKIE => $lanes[$lane][0], CURLOPT_TIMEOUT => 40]); if ($j[1] !== null) { curl_setopt_array($c, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => http_build_query($j[1] + ($token ? ['csrf' => $lanes[$lane][1]] : []) + ['once' => bin2hex(random_bytes(16))])]); } curl_multi_add_handle($mh, $c); $busy[(int) $c] = [$lane, $j, $c]; }
        curl_multi_exec($mh, $on); curl_multi_select($mh, 0.2); while ($i = curl_multi_info_read($mh)) { $c = $i['handle']; [$lane, $j] = $busy[(int) $c]; $see($j, (int) curl_getinfo($c, CURLINFO_RESPONSE_CODE), (string) curl_multi_getcontent($c)); $n++; curl_multi_remove_handle($mh, $c); unset($busy[(int) $c]); $free[] = $lane; }
    } return $n;
};

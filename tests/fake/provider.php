<?php
// A stand-in for MTN, Paystack, an open JSON provider and an SMS gateway. Only the tests start it, on this computer. Not part of the application.
declare(strict_types=1);
$dir = getenv('FAKE_DIR'); if (PHP_SAPI !== 'cli-server' || $dir === false || !is_dir($dir)) { http_response_code(404); exit; }
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH); $method = $_SERVER['REQUEST_METHOD']; $raw = (string) file_get_contents('php://input'); $in = json_decode($raw, true) ?: []; $h = static fn(string $k): string => (string) ($_SERVER['HTTP_' . $k] ?? '');
file_put_contents("$dir/calls.log", "$method $path $raw\n", FILE_APPEND);
$out = static function (int $s, mixed $v = null): never { http_response_code($s); header('Content-Type: application/json'); if ($v !== null) { echo json_encode($v); } exit; };
$file = static fn(string $k): string => $dir . '/' . preg_replace('/[^A-Za-z0-9_-]/', '_', $k) . '.json'; $read = static fn(string $k): ?array => is_file($file($k)) ? json_decode((string) file_get_contents($file($k)), true) : null; $save = static fn(string $k, array $v) => file_put_contents($file($k), json_encode($v));
// MTN Mobile Money
if (preg_match('~^/(collection|disbursement)/token/$~', $path, $m)) { if ($h('OCP_APIM_SUBSCRIPTION_KEY') !== "sub-$m[1]" || ($_SERVER['PHP_AUTH_USER'] ?? '') !== 'user-1' || ($_SERVER['PHP_AUTH_PW'] ?? '') !== 'key-1') { $out(401, ['message' => 'Access denied']); } $out(200, ['access_token' => "tok-$m[1]", 'token_type' => 'access_token', 'expires_in' => 3600]); }
if (preg_match('~^/(collection|disbursement)/v1_0/(requesttopay|transfer|account/balance)(?:/([\w-]+))?$~', $path, $m)) {
    if ($h('AUTHORIZATION') !== "Bearer tok-$m[1]" || $h('OCP_APIM_SUBSCRIPTION_KEY') !== "sub-$m[1]" || $h('X_TARGET_ENVIRONMENT') !== 'sandbox') { $out(401); } if ($m[2] === 'account/balance') { $out(200, ['availableBalance' => '100', 'currency' => 'EUR']); }
    if ($method === 'POST') { $k = $h('X_REFERENCE_ID'); if (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $k)) { $out(400); } if ($read($k) !== null) { $out(409, ['code' => 'RESOURCE_ALREADY_EXIST']); } if ($in['amount'] === '5.55') { $out(400, ['message' => 'Payer not found']); } if ($in['amount'] === '6.66') { $out(500, ['message' => 'never stored']); }
        $save($k, ['amount' => $in['amount'], 'currency' => $in['currency'], 'externalId' => $in['externalId'], 'status' => 'PENDING'] + (isset($in['payer']) ? ['payer' => $in['payer']] : ['payee' => $in['payee']])); if ($in['amount'] === '4.44') { $out(500, ['message' => 'stored but answered badly']); } $out(202); }
    $v = $read($m[3] ?? ''); $v === null ? $out(404, ['code' => 'RESOURCE_NOT_FOUND']) : $out(200, $v);
}
// Paystack
if (str_starts_with($path, '/ps/')) {
    $path = substr($path, 3); if ($h('AUTHORIZATION') !== 'Bearer sk_test_0123456789abcdef') { $out(401, ['status' => false, 'message' => 'Invalid key']); } if ($path === '/balance') { $out(200, ['status' => true, 'data' => [['currency' => 'GHS', 'balance' => 1]]]); }
    if ($path === '/charge') { $save($in['reference'], ['id' => random_int(100000, 999999), 'domain' => 'test', 'status' => 'pending', 'reference' => $in['reference'], 'amount' => $in['amount'], 'currency' => $in['currency'], 'fees' => null, 'gateway_response' => '', 'phone' => $in['mobile_money']['phone'], 'provider' => $in['mobile_money']['provider']]); $out(200, ['status' => true, 'message' => 'Charge attempted', 'data' => ['reference' => $in['reference'], 'status' => $in['mobile_money']['provider'] === 'vod' ? 'send_otp' : 'pay_offline', 'display_text' => 'Please approve']]); }
    if ($path === '/charge/submit_otp') { $in['otp'] === '123456' ? $out(200, ['status' => true, 'data' => ['status' => 'pay_offline']]) : $out(400, ['status' => false, 'message' => 'Wrong code']); }
    if ($path === '/transferrecipient') { $out(201, ['status' => true, 'data' => ['recipient_code' => 'RCP_' . $in['bank_code']]]); } if ($path === '/transfer') { $save($in['reference'], ['id' => random_int(100000, 999999), 'domain' => 'test', 'status' => 'pending', 'reference' => $in['reference'], 'amount' => $in['amount'], 'currency' => $in['currency'], 'reason' => $in['reason']]); $out(200, ['status' => true, 'data' => ['status' => 'pending']]); }
    if (preg_match('~^/(?:transaction|transfer)/verify/([\w-]+)$~', $path, $m)) { $v = $read($m[1]); $v === null ? $out(404, ['status' => false, 'message' => 'Transaction reference not found']) : $out(200, ['status' => true, 'data' => $v]); }
}
// A provider set up from its own document
if ($path === '/open/collect') { if (($_SERVER['PHP_AUTH_USER'] ?? '') !== 'open') { $out(401); } $save($in['ref'], ['ref' => $in['ref'], 'state' => 'WAIT', 'pesewas' => $in['pesewas'], 'cur' => $in['cur'], 'tid' => 'T' . random_int(1000, 9999)]); $out(200, ['ok' => true, 'tid' => null]); }
if (preg_match('~^/open/status/([\w-]+)$~', $path, $m)) { $v = $read($m[1]); $v === null ? $out(404) : $out(200, ['data' => $v]); }
if ($path === '/sms') { if (str_contains($raw, 'busy')) { $out(503); } if (str_contains($raw, '0244000999') || str_contains($raw, '233244000999')) { $out(400, ['error' => 'bad number']); } $out(200, ['status' => 'sent', 'message_id' => 'M' . substr(hash('sha256', $raw), 0, 12)]); }
// An SMS provider that takes everything in the address. A wrong key is answered with 200, as some real ones do.
if ($path === '/smslink') { if (($_GET['api_key'] ?? '') !== 'link-key-1234567') { $out(200, ['status' => 'error', 'message' => 'Wrong key ' . ($_GET['api_key'] ?? '')]); } file_put_contents("$dir/links.log", $method . ' ' . json_encode($_GET, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND); http_response_code(200); header('Content-Type: text/plain'); echo '1701|233244000111|77881234567'; exit; }
if ($path === '/redirect') { header('Location: /sms'); $out(302); }
$out(404);

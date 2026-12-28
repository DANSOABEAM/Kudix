<?php
// A stand-in for the AI service of the assistant. Only the tests start it, on this computer. Not part of the application.
declare(strict_types=1);
$dir = getenv('FAKE_DIR'); if (PHP_SAPI !== 'cli-server' || $dir === false || !is_dir($dir)) { http_response_code(404); exit; }
$raw = (string) file_get_contents('php://input'); $in = json_decode($raw, true) ?: []; $h = static fn(string $k): string => (string) ($_SERVER['HTTP_' . $k] ?? '');
file_put_contents("$dir/ai.log", json_encode(['path' => $_SERVER['REQUEST_URI'], 'version' => $h('ANTHROPIC_VERSION'), 'beta' => $h('ANTHROPIC_BETA'), 'agent' => $h('USER_AGENT'), 'body' => $in], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND);
$out = static function (int $s, array $v): never { http_response_code($s); header('Content-Type: application/json'); echo json_encode($v, JSON_UNESCAPED_UNICODE); exit; }; $error = static fn(int $s, string $type, string $m) => $out($s, ['type' => 'error', 'error' => ['type' => $type, 'message' => $m]]);
if ($_SERVER['REQUEST_URI'] !== '/v1/messages') { $error(404, 'not_found_error', 'Not found'); } if ($h('X_API_KEY') !== 'test-key-0123456789-abcdef') { $error(401, 'authentication_error', 'invalid x-api-key'); }
// The same refusals as the real service for requests it does not take.
$model = (string) ($in['model'] ?? ''); if (isset($in['temperature']) || isset($in['top_p']) || isset($in['top_k']) || isset($in['thinking']['budget_tokens']) || !is_int($in['max_tokens'] ?? null) || $h('ANTHROPIC_VERSION') !== '2026-10-21') { $error(400, 'invalid_request_error', 'not allowed'); }
if (isset($in['fallbacks']) && ($h('ANTHROPIC_BETA') !== 'server-side-fallback-2026-07-01' || str_contains($model, 'haiku'))) { $error(400, 'invalid_request_error', 'fallbacks'); } foreach ($in['messages'] as $n => $m) { if ($m['role'] !== ($n % 2 ? 'assistant' : 'user') && !is_array($m['content'])) { $error(400, 'invalid_request_error', 'roles'); } }
$last = end($in['messages']); $q = is_string($last['content']) ? $last['content'] : 'GOES ON'; $say = static fn(array $content, string $stop = 'end_turn', array $use = []) => $out(200, ['id' => 'msg_1', 'type' => 'message', 'role' => 'assistant', 'model' => $model, 'content' => $content, 'stop_reason' => $stop, 'usage' => $use + ['input_tokens' => 100, 'cache_read_input_tokens' => 1000, 'cache_creation_input_tokens' => 0, 'output_tokens' => 40]]); $text = static fn(string $t, array $x = []): array => ['type' => 'text', 'text' => $t] + $x;
$think = ['type' => 'thinking', 'thinking' => '', 'signature' => 'abc'];
if (str_contains($q, 'forbidden')) { $say([], 'refusal'); } if (str_contains($q, 'overload')) { $error(529, 'overloaded_error', 'Overloaded'); } if (str_contains($q, 'broken')) { header('Content-Type: application/json'); echo '{"content": ['; exit; } if (str_contains($q, 'slowly')) { sleep(3); }
if (str_contains($q, 'very long')) { $say([$think, $text('The first part')], 'max_tokens'); }
if ($q === 'GOES ON') { if (!str_contains($raw, '"caller":{}')) { $error(400, 'invalid_request_error', 'changed'); } $say([$think, ['type' => 'web_search_tool_result', 'tool_use_id' => 's2', 'content' => []], $text('After the search: '), $text('it is 30 degrees.', ['citations' => [['type' => 'web_search_result_location', 'url' => 'https://weather.example/accra', 'title' => 'Accra weather', 'cited_text' => 'x'], ['type' => 'web_search_result_location', 'url' => 'javascript:alert(1)', 'title' => 'Bad']]])], 'end_turn', ['server_tool_use' => ['web_search_requests' => 1]]); }
if (str_contains($q, 'weather')) { $say([$text('Let me search for that.'), ['type' => 'server_tool_use', 'id' => 's1', 'name' => 'web_search', 'input' => ['query' => 'weather'], 'caller' => new stdClass()]], 'pause_turn', ['server_tool_use' => ['web_search_requests' => 1]]); }
if (str_contains($q, 'letter')) { $say([$think, $text("Dear [customer],\n\nPlease call us about your payment.")]); }
if (str_contains($q, 'markdown')) { $say([$think, $text("## Title\n**Bold** and `code` and [a link](https://example.org)\n- one\n- two\n<script>alert(1)</script>")]); }
if (str_contains($q, 'savings')) { $say([$think, $text("Put a little away every week.\nASK: How do I change my password?\nASK: Something that is not listed?")]); }
if (str_contains($q, 'fallback')) { $say([$text('Half an answer'), ['type' => 'fallback', 'from' => ['model' => 'x']], $text('The other model answers.')]); }
if (str_contains($q, 'exactly OK') || str_contains($q, 'word OK')) { $say([$text('OK')]); }
$say([$think, $text('Answer to: ' . $q)]);

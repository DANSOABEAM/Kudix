// Answers to any question, on any subject, by Claude, the AI model of Anthropic. It works only when the platform team has entered a key and switched it on.
//
//  * What KUDIX knows itself, such as figures, customers and tasks, is answered on this server and never sent.
//  * Sent are the question, the last few general questions with their answers, and the help texts of KUDIX that this person may see. No record, balance or report is ever sent.
//  * Phone, account and ID numbers, email addresses and the full names of customers are taken out of the question first.
//  * The answer is shown as plain text. It can start nothing in KUDIX.

// Model => [name, description, whether the service may pass a declined question to another Claude model].
const AI_MODELS = ['claude-opus-5-6' => ['Claude Opus 5.6', 'the best answers', true], 'claude-sonnet-5-6' => ['Claude Sonnet 5.6', 'good answers for about half the price', true], 'claude-haiku-5-5' => ['Claude Haiku 5.5', 'short, simple answers for the lowest price', false]];
const AI_AREAS = ['platform' => 'The platform team', 'tenant' => 'Staff of institutions'];
const AI_START = ['assistant_on' => '0', 'assistant_key' => '', 'assistant_model' => 'claude-opus-5-6', 'assistant_web' => '1', 'assistant_areas' => 'platform,tenant', 'assistant_person_limit' => '30', 'assistant_day_limit' => '500'];

/** The saved settings. The key stays encrypted here. */
function ai_settings(): array { return array_filter(q("SELECT setting_key, setting_value FROM platform_settings WHERE setting_key LIKE 'assistant\\_%'")->fetchAll(PDO::FETCH_KEY_PAIR), static fn($v) => $v !== null && $v !== '') + AI_START; }
/** The key in readable form, or null. It is never shown, logged or sent anywhere but to the service. */
function ai_key(array $set): ?string { if ($set['assistant_key'] === '') { return null; } try { return decrypt_secret($set['assistant_key'], 'assistant'); } catch (RuntimeException) { kudix_log('warning', 'The saved key of the assistant cannot be read'); return null; } }
/** Whether general questions can be answered in this area. */
function ai_on(array $set): bool { return $set['assistant_on'] === '1' && $set['assistant_key'] !== '' && in_array(KUDIX_PORTAL, explode(',', $set['assistant_areas']), true); }
/** General questions asked today: [by this person, by everyone]. */
function ai_used(): array
{
    $a = $GLOBALS['kudixAccount']; $r = one("SELECT COUNT(*) AS n, COALESCE(SUM(actor_type = ? AND actor_id = ?), 0) AS mine FROM audit_logs WHERE action = 'assistant.asked' AND created_at >= UTC_DATE()", [KUDIX_ACCOUNT_TYPE, $a['id']]); return [(int) $r['mine'], (int) $r['n']];
}
/** Takes numbers and addresses that point to a person out of a text, and the given names. $kept remembers which name each mark stands for, so that the person reads the name again in the answer. */
function ai_mask(string $text, array $names = [], array &$kept = []): string
{
    usort($names, static fn($a, $b) => mb_strlen($b) <=> mb_strlen($a)); foreach ($names as $n) { $text = (string) preg_replace_callback('~(?<!\p{L})' . preg_replace('~\s+~u', '\s+', preg_quote(trim($n), '~')) . '(?!\p{L})~iu', static function (array $m) use (&$kept): string { $at = array_search(mb_strtolower($m[0]), array_map('mb_strtolower', $kept), true); if ($at === false) { $kept[$at = '[customer' . ($kept === [] ? '' : ' ' . (count($kept) + 1)) . ']'] = $m[0]; } return $at; }, $text); }
    return (string) preg_replace(['~[^\s@<>]+@[^\s@<>]+\.[a-z]{2,}~iu', '~\bGHA[- ]?\d{6,}[- ]?\d?\b~i', '~(?<![\d.,])(?:\+|00)?233[ -]?\d{2}[ -]?\d{3}[ -]?\d{4}(?!\d)~', '~(?<![\d.,])0[25]\d[ -]?\d{3}[ -]?\d{4}(?!\d)~', '~\b[A-Z]{0,4}-?\d{10,}\b~i'], ['[email]', '[ID number]', '[phone number]', '[phone number]', '[number]'], $text);
}
/** Sends one request. Returns [status or 0, answer as array or null, answer as it came]. */
function ai_call(string $key, array $body, int $seconds = 60): array
{
    // Only the tests on this computer use another address.
    $own = $GLOBALS['config']['assistant_address'] ?? null; $test = !$GLOBALS['isProduction'] && is_string($own) && preg_match('~^http://127\.0\.0\.1:\d+$~', $own) === 1;
    $head = ['Content-Type: application/json', 'anthropic-version: 2026-10-21', 'x-api-key: ' . preg_replace('/\s/', '', $key)]; if (isset($body['fallbacks'])) { $head[] = 'anthropic-beta: server-side-fallback-2026-07-01'; }
    $c = curl_init(($test ? $own : 'https://api.anthropic.com') . '/v1/messages'); $got = '';
    $o = [CURLOPT_POST => true, CURLOPT_POSTFIELDS => json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE), CURLOPT_HTTPHEADER => $head, CURLOPT_FOLLOWLOCATION => false, CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_TIMEOUT => $seconds, CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_PROTOCOLS => $test ? CURLPROTO_HTTP : CURLPROTO_HTTPS, CURLOPT_WRITEFUNCTION => static function ($c, string $part) use (&$got): int { if (strlen($got) + strlen($part) > 8388608) { return 0; } $got .= $part; return strlen($part); }];
    if (!$test && (string) ini_get('curl.cainfo') === '' && defined('CURLSSLOPT_NATIVE_CA')) { $o[CURLOPT_SSL_OPTIONS] = CURLSSLOPT_NATIVE_CA; }
    curl_setopt_array($c, $o); curl_exec($c); $no = curl_errno($c); $status = $no === 0 ? (int) curl_getinfo($c, CURLINFO_RESPONSE_CODE) : 0; curl_close($c); $a = json_decode($got, true); $a = is_array($a) ? $a : null;
    if ($status !== 200) { kudix_log('warning', 'Assistant service: ' . ($no !== 0 ? curl_strerror($no) : "status $status, " . (string) ($a['error']['type'] ?? 'no reason'))); }
    return [$status, $a, $got];
}
/** The words of an answer: [text, sources as [title, address]]. */
function ai_words(array $content): array
{
    // What is said before a search or before another model took over is not part of the answer.
    $from = 0; foreach ($content as $n => $b) { if (str_ends_with((string) ($b['type'] ?? ''), '_tool_result') || ($b['type'] ?? '') === 'fallback') { $from = $n + 1; } } $text = ''; $from_web = [];
    foreach (array_slice($content, $from) as $b) { if (($b['type'] ?? '') !== 'text') { continue; } $text .= (string) ($b['text'] ?? ''); foreach ((array) ($b['citations'] ?? []) as $x) { $u = (string) ($x['url'] ?? ''); if (preg_match('~^https?://[^\s"<>]+$~i', $u) && count($from_web) < 5) { $from_web[$u] ??= [mb_substr(trim((string) ($x['title'] ?? '')) ?: (string) parse_url($u, PHP_URL_HOST), 0, 90), $u]; } } }
    // The window shows plain text, so signs of Markdown are taken out.
    $text = (string) preg_replace(['~\r~', '~^\s{0,3}#{1,6}\s+~mu', '~\*\*(.+?)\*\*~su', '~__(.+?)__~su', '~`{1,3}~', '~\[([^\]\n]+)\]\((https?://[^)\s]+)\)~u', '~^\s*[-*]\s+~mu', '~^\s*-{3,}\s*$~mu', '~\n{3,}~'], ['', '', '$1', '$1', '', '$1 ($2)', '• ', '', "\n\n"], $text);
    return [trim($text), array_values($from_web)];
}
/** What the model is told about its work and about KUDIX. It is the same for everyone with the same rights, so the service can keep it ready. */
function ai_brief(array $topics): string
{
    $who = ['platform' => 'someone of the KUDIX platform team, which runs the system for many institutions', 'tenant' => 'a member of staff of a savings, susu or microfinance institution'][KUDIX_PORTAL]; $help = '';
    foreach ($topics as $t) { $a = $t['say'] ?? $t['answer']; $help .= 'Q: ' . $t['ask'] . "\n" . (is_string($a) ? "A: $a" : (is_array($a) ? 'A: ' . ($a['text'] ?? '') . implode('', array_map(static fn($x) => ' ' . $x, $a['list'] ?? [])) . (($a['links'] ?? []) !== [] ? ' Page: ' . implode(', ', array_column($a['links'], 0)) . '.' : '') : 'A: KUDIX works this out from its records when exactly this is asked.')) . "\n"; }
    return "You are the KUDIX assistant, in a small chat window inside KUDIX Micro Banking, a system that microfinance, savings and susu institutions in Ghana work with. You are talking with $who.\n\n"
        . "Answer any question they ask, on any subject: how KUDIX works, banking and accounting, calculations, letters and messages, languages, general knowledge, or everyday matters. A question does not have to be about KUDIX.\n\n"
        . "How to write: the window is narrow and shows plain text only, so use no Markdown, tables or headings. Start with the answer in one or two sentences. Then explain it well: why it is so, the steps in their order, and a short example with figures in cedis when that helps. Most explanations need 120 to 350 words; a greeting, a date or a simple fact needs one line. Put list items on lines that start with \"- \". Write in the language they write in, in plain words. Amounts are in Ghana cedis unless they say otherwise.\n\n"
        . "What you cannot see: you have no access to the records of KUDIX. Customers, accounts, balances and totals are not visible to you, and you cannot record, approve or change anything. Before a question reaches you, names and numbers of customers are replaced by marks such as [customer] or [number]. Use such a mark as it is where the name belongs, for example in a letter; KUDIX puts the name back. When they want a figure or a record, say where KUDIX shows it instead of guessing.\n\n"
        . "Questions about using KUDIX: rely on the help between the <help> tags. If it does not cover the question, say so and suggest asking their administrator or KUDIX support; do not make up menus, fees or rules. You do not know the interest rates, charges or policies of their institution.\n\n"
        . "Law, tax, banking rules, health and investments: give general information and say who can confirm it for their case. Do not say that KUDIX is approved or licensed by any authority. Never ask for a password, PIN or code, and if someone else asks them for one, tell them not to give it.\n\n"
        . "When a question from the help would give them what they need, end with one or two lines of the form \"ASK: \" followed by that question exactly as it is written after \"Q: \". KUDIX turns such a line into a button.\n\n<help>\n$help</help>";
}
/** The function that answers general questions, or null when that is switched off here. $names gives the customers named in a text, whose names must not leave the server. */
function ai_for(array $topics, callable $names): ?callable { return ai_on(ai_settings()) ? static fn(string $text): array => ai_answer($text, $topics, $names($text)) : null; }
function ai_answer(string $question, array $topics, array $names): array
{
    $set = ai_settings(); [$mine, $all] = ai_used(); $known = array_column($topics, 'ask'); $sorry = static fn(string $t): array => ['text' => $t];
    if ($mine >= (int) $set['assistant_person_limit']) { return $sorry("You have asked as many general questions as one person may ask in a day ($mine). Questions about KUDIX still work."); }
    if ($all >= (int) $set['assistant_day_limit']) { return $sorry('The general questions for today are used up. Questions about KUDIX still work.'); }
    $key = ai_key($set); $model = isset(AI_MODELS[$set['assistant_model']]) ? $set['assistant_model'] : AI_START['assistant_model']; if ($key === null) { return $sorry('General questions cannot be answered at the moment. Questions about KUDIX still work.'); }
    $kept = $_SESSION['ai_names'] ?? []; $ask = ai_mask($question, $names, $kept); $talk = []; foreach ($_SESSION['ai_talk'] ?? [] as [$x, $y]) { $talk[] = ['role' => 'user', 'content' => $x]; $talk[] = ['role' => 'assistant', 'content' => $y]; } $talk[] = ['role' => 'user', 'content' => $ask];
    $body = ['model' => $model, 'max_tokens' => 8000, 'output_config' => ['effort' => 'medium'], 'messages' => $talk, 'system' => [['type' => 'text', 'text' => ai_brief($topics), 'cache_control' => ['type' => 'ephemeral']], ['type' => 'text', 'text' => 'Today is ' . (new DateTimeImmutable('now', new DateTimeZone($GLOBALS['kudixTimezone'] ?? 'Africa/Accra')))->format('l j F Y') . '. They are in Ghana.']]];
    if (AI_MODELS[$model][2]) { $body['fallbacks'] = 'default'; } if ($set['assistant_web'] === '1') { $body['tools'] = [['type' => 'web_search_20260318', 'name' => 'web_search', 'max_uses' => 3, 'user_location' => ['type' => 'approximate', 'country' => 'GH', 'timezone' => 'Africa/Accra']]]; }
    // Other pages of this person must not wait for the answer, so the session is let go in the meantime.
    session_write_close(); set_time_limit(120); $until = microtime(true) + 75; $use = ['in' => 0, 'out' => 0, 'searches' => 0]; $content = [];
    for ($n = 0; $n < 3; $n++) {
        [$status, $a, $raw] = ai_call($key, $body, max(5, (int) ($until - microtime(true)))); $u = $a['usage'] ?? []; $use['in'] += (int) ($u['input_tokens'] ?? 0) + (int) ($u['cache_read_input_tokens'] ?? 0) + (int) ($u['cache_creation_input_tokens'] ?? 0); $use['out'] += (int) ($u['output_tokens'] ?? 0); $use['searches'] += (int) ($u['server_tool_use']['web_search_requests'] ?? 0);
        $stop = $status === 200 ? (string) ($a['stop_reason'] ?? '') : 'error'; $part = is_array($a['content'] ?? null) ? $a['content'] : []; $content = [...$content, ...$part]; if ($stop !== 'pause_turn' || $until - microtime(true) < 10) { break; } $body['messages'][] = ['role' => 'assistant', 'content' => json_decode($raw)->content]; // a long search goes on where it stopped, with its first part exactly as it came
    }
    [$text, $web] = $stop === 'refusal' || $stop === 'error' ? ['', []] : ai_words($content); $good = $text !== '';
    // The record says that a question was sent and what it cost, never what was asked.
    audit('assistant.asked', $good ? 'success' : 'failed', ['after' => ['model' => (string) ($a['model'] ?? $model), 'tokens_in' => $use['in'], 'tokens_out' => $use['out'], 'searches' => $use['searches']] + ($good ? [] : ['why' => $stop === 'error' ? "status $status" : $stop])]);
    if ($stop === 'refusal') { return $sorry('I cannot help with that question. Try to ask it in another way, or ask me something else.'); }
    if (!$good) { return ['text' => 'I cannot reach the service for general questions at the moment. Try again in a minute. Questions about KUDIX still work.', 'more' => [['Try again', $question]], 'retry' => true]; }
    $more = []; $text = trim((string) preg_replace_callback('~^\s*ASK:\s*(.+?)\s*$~miu', static function (array $m) use (&$more, $known): string { foreach ($known as $k) { if (mb_strtolower(rtrim($k, '?')) === mb_strtolower(rtrim($m[1], '?. '))) { $more[$k] = $k; } } return ''; }, $text));
    if ($stop === 'max_tokens') { $text .= "\n\n(This answer was too long and is cut off here. Ask me to go on.)"; }
    if (session_status() !== PHP_SESSION_ACTIVE) { session_start(['save_path' => $GLOBALS['sessionDir'], 'use_strict_mode' => true, 'use_only_cookies' => true]); } if (isset($_SESSION['auth_token'])) { $_SESSION['ai_talk'] = array_slice([...$_SESSION['ai_talk'] ?? [], [$ask, mb_substr($text, 0, 4000)]], -6); $_SESSION['ai_names'] = array_slice($kept, 0, 50, true); }
    return ['text' => strtr($text, $kept), 'sources' => $web, 'more' => array_slice(array_values($more), 0, 2), 'ai' => true];
}

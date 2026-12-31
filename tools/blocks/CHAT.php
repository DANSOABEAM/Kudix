// The assistant: finds the answer that fits a question best, and sends it as JSON.
// It works on this server with the rules below: questions about KUDIX, figures, sums and dates never leave it. Only when nothing here fits, and only when the platform team has switched
// general questions on, is a question passed to the AI model (see the block AI). It only reads and explains; it never records or changes anything.
//
// A topic is ['ask' => question shown as a suggestion, 'words' => other words people use, 'kind' => count|how|why|who, 'answer' => text, answer array or function].
// 'does' names further words that ask for the same work, and 'plus' a small preference when two topics fit alike.  'like' is a pattern of whole questions that mean this topic.
// 'say' is what the AI is told when the answer itself is worked out for the person.
// 'when' marks a figure that can be given for any period: its function gets the first day, the last day and the period in words.
// An answer array holds 'text', 'rows' ([label, value]), 'list' (lines), 'links' ([label, page]), 'more' (further questions, or [label, question]),
// 'cards' (people or records with buttons), 'form' (a small calculator), 'want' (the assistant asked something back; the next message is the answer),
// 'hint' (what to type now) and 'tour' (the first link can be followed with step-by-step guidance on that page).
// The browser sends back which topic was last and what was asked. Both only choose among topics and tasks that this person has anyway.

/** Phrases that mean one thing, before the text is cut into words. */
const CHAT_PHRASES = ['~\bwho (has |have )?(changed|deleted|did|edited|created|entered|recorded|made)\b~u' => ' audit who ', '~\b(cant|cannot|can not|dont|do not|not able to|unable to)( i| we)? (see|find|access|open|view)\b~u' => ' hiddenpage ', '~\bmobile money\b|\bmomo\b|\bpaystack\b~u' => ' mobilemoney ', '~\bfixed deposits?\b|\bterm deposits?\b~u' => ' fixeddeposit ', '~\b(sign|log)(ed|ged|ging|ing)? ?(in|on)\b|\blogin\b~u' => ' signin ', '~\b(sign|log)(ed|ged|ging|ing)? ?(out|off)\b|\blogout\b~u' => ' signout ', '~\bpa(y|id|ying)[ -]?outs?\b|\bdisburs\w*~u' => ' payout ', '~\bset(ting)?[ -]?up\b|\bconfigur\w*~u' => ' setup ', '~\bpay(ing)?[ -]?back\b|\brepay\w*|\binstal?lments?\b~u' => ' repayment ', '~\b(credit|loan) officers?\b~u' => ' officer ', '~\bsender ?id\b|\bapi ?keys?\b~u' => ' sms ', '~\btext messages?\b|\btexts?\b~u' => ' sms ', '~\b(two|2)[ -]?(factor|fa|step)( authentication)?\b|\bauthenticator\b~u' => ' twofactor ', '~\bcash ?out\b|\btake(n)? (money )?out\b|\bwithdraw\w*~u' => ' withdrawal ', '~\bpay(ing)? in\b|\bput(ting)? (money )?in\b|\bpaid in\b|\bdeposit(s|ed|ing)?\b~u' => ' deposit ', '~\bexcel\b|\bcsv\b|\bspread ?sheets?\b~u' => ' excel ', '~\bportfolio at risk\b~u' => ' par ', '~\bbusiness (day|date)\b~u' => ' businessday ', '~\baudit (log|trail)\b~u' => ' audit ', '~\bonline (access|banking)\b~u' => ' online ', '~\bstarting codes?\b~u' => ' startcode ', '~\bread[ -]?only\b~u' => ' readonly ', '~\bwrite[ -]?off\b|\bwritten[ -]?off\b~u' => ' writeoff ', '~\bbank of ghana\b|\bbog\b|\borass\b~u' => ' regulator '];
/** Words that are treated as the first word of their group. */
const CHAT_SAME = ['customer client member people person depositor borrower', 'loan borrow lend lending credit', 'late overdue arrear default defaulter defaulted owing behind', 'approve approval authorise authorize authorisation confirm accept sanction decide', 'refuse reject decline', 'reversal reverse cancel undo wrong mistake error correct correction', 'delete remove erase', 'staff worker employee user colleague', 'add create new register enrol enroll upload attach', 'open start begin', 'change edit update modify amend', 'till drawer', 'collect collection collector', 'balance worth', 'report statistic', 'password passcode', 'unlock locked lock blocked block', 'support helpdesk', 'print printing pdf', 'photo picture image', 'plan subscription package module', 'waiting pending wait unapproved', 'notice notification alert bell', 'institution tenant company', 'invoice bill billing', 'expense spending', 'journal entry ledger', 'savings saving', 'rights permission allowed role', 'find search look lookup', 'close end closing', 'branch office'];
const CHAT_SKIP = ' a an the i me my we our us you your to of for in on at is are was were be been do does did can could should would will shall may might how what where when who whom which why please want need tell show give see get got has have had it its this that these those and or with from by as if so then there any some into about just also am im ive don dont doesnt cant now up out he she they them their his her thing go make let kindly like us one much many money system kudix ';

/** The words of a text that carry its meaning, in one common form. */
function chat_words(string $text): array
{
    static $same = null; if ($same === null) { $same = []; foreach (CHAT_SAME as $g) { $g = explode(' ', $g); foreach ($g as $w) { $same[$w] = $g[0]; } } }
    $text = preg_replace("~['’]~u", '', mb_strtolower($text)); $text = (string) preg_replace(array_keys(CHAT_PHRASES), array_values(CHAT_PHRASES), $text); $out = [];
    foreach (preg_split('~[^\p{L}\p{N}]+~u', $text, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $w) {
        if (mb_strlen($w) < 2 || str_contains(CHAT_SKIP, " $w ")) { continue; }
        foreach ([$w, preg_replace('~ies$~', 'y', $w), preg_replace('~s$~', '', $w), preg_replace('~(ing|ed|es)$~', '', $w), preg_replace('~(ing|ed|es)$~', 'e', $w)] as $form) { if (isset($same[$form])) { $w = $same[$form]; $out[$w] = true; continue 2; } }
        $out[mb_strlen($w) > 3 ? preg_replace(['~ies$~', '~([^s])s$~', '~(ing|ed)$~'], ['y', '$1', ''], $w) : $w] = true;
    }
    return array_map('strval', array_keys($out));
}
/** Whether two words are the same, allowing one wrong letter in a longer word. */
function chat_same(string $a, string $b): bool { return $a === $b || (strlen($a) > 4 && strlen($b) > 4 && $a[0] === $b[0] && !ctype_digit($a) && levenshtein(substr($a, 0, 60), substr($b, 0, 60)) === 1); }
/** Topics in order of how well they fit, as [score, topic, share of the question that the topic covers]. */
function chat_rank(string $question, array $topics): array
{
    $ask = chat_words($question); if ($ask === []) { return []; } $q = mb_strtolower($question); $sets = []; $seen = [];
    $kind = match (true) { preg_match('~\bwho (can|may|should|do|does|must|has|approves?)\b~u', $q) === 1 => 'who', preg_match('~\bwho (is|are|owes?)\b|\bwhich\b|\b(customers|people) who\b~u', $q) === 1 => 'count', preg_match('~\bwhy\b|\bmean(s|ing)?\b|\bexplain\b|\bwhat (is|are|does) (a |an |the )?(guaranteed |cash |balance |income |trial )?\w+\??$~u', $q) === 1 => 'why', preg_match('~\bhow (many|much)\b|\btoday\b|\btotals?\b|\blist\b|\bmy\b.*\b(balance|till)\b|\bany\b|\bare there\b|\bis (my|the)\b~u', $q) === 1 => 'count', preg_match('~\bhow\b|\bwhere\b|\bcan i\b|\bsteps?\b|\bwant to\b|\bneed to\b~u', $q) === 1 => 'how', default => '' };
    foreach ($topics as $n => $t) { $sets[$n] = [chat_words($t['ask']), chat_words(($t['words'] ?? '') . ' ' . implode(' ', $t['does'] ?? []))]; foreach (array_unique([...$sets[$n][0], ...$sets[$n][1]]) as $w) { $seen[$w] = ($seen[$w] ?? 0) + 1; } }
    $weight = static fn(string $w): float => log(1 + count($topics) / ($seen[$w] ?? 1)); $all = array_sum(array_map($weight, $ask)); $rank = [];
    foreach ($topics as $n => $t) {
        $hit = 0.0; $own = 0.0; foreach ($ask as $w) { foreach ([...$sets[$n][0], ...$sets[$n][1]] as $k => $x) { if (chat_same($w, $x)) { $hit += $weight($w) * ($w === $x ? 1 : .8); if ($k < count($sets[$n][0])) { $own += $weight($x); } break; } } }
        if ($hit <= 0) { continue; } $size = array_sum(array_map($weight, $sets[$n][0])); $score = .7 * $hit / $all + .3 * ($size > 0 ? min(1, $own / $size) : 0);
        // The kind of question decides between topics about the same thing, and so does the first word of a title, which is what someone wants to do.
        $is = $t['kind'] ?? 'how'; $fit = $kind === '' ? ($is === 'how' ? .04 : 0) : ($kind === $is || ($kind === 'who' && $is === 'how') ? .12 : ([$kind, $is] === ['how', 'count'] || [$kind, $is] === ['count', 'how'] ? -.15 : 0));
        $rank[] = [$score + $fit + ($is === 'how' && $kind !== 'count' && array_intersect([str_starts_with($t['ask'], 'How do I') ? $sets[$n][0][0] ?? '' : '', ...($t['does'] ?? [])], $ask) !== [] ? .14 : 0) + ($t['plus'] ?? 0) + (isset($t['like']) && preg_match($t['like'], $q) === 1 ? .5 : 0), $t, $hit / $all];
    }
    usort($rank, static fn($a, $b) => $b[0] <=> $a[0]); return $rank;
}
/** Ways to name a period, and what they mean on a business date. */
const CHAT_PERIODS = '~\b(?:(?:in|for|during|on|since) )?(today|yesterday|(?:this|last|past|previous) (?:week|month|year)|(?:the )?(?:last|past) \d{1,3} (?:days?|weeks?|months?)|(?:january|february|march|april|may(?= \d{4})|june|july|august|september|october|november|december)(?: \d{4})?)\b~u';
/** The period named in a question as [first day, last day, words], or null. */
function chat_period(string $text, string $today): ?array
{
    if (preg_match(CHAT_PERIODS, mb_strtolower($text), $m) !== 1) { return null; } $d = new DateTimeImmutable($today); $x = preg_replace(['~^the ~', '~\b(past|previous)\b~'], ['', 'last'], $m[1]); $f = static fn(DateTimeImmutable $a, DateTimeImmutable $b, string $w): array => [$a->format('Y-m-d'), $b->format('Y-m-d'), $w];
    if (preg_match('~^last (\d+) (day|week|month)~', $x, $n)) { $n[1] = max(1, (int) $n[1]); return $f($n[2] === 'month' ? $d->modify("-$n[1] months")->modify('+1 day') : $d->modify('-' . ($n[1] * ($n[2] === 'week' ? 7 : 1) - 1) . ' days'), $d, $x); }
    return match ($x) {
        'today' => $f($d, $d, 'today'), 'yesterday' => $f($d->modify('-1 day'), $d->modify('-1 day'), 'yesterday'),
        'this week' => $f($d->modify('monday this week'), $d, $x), 'last week' => $f($d->modify('monday last week'), $d->modify('sunday last week'), $x),
        'this month' => $f($d->modify('first day of this month'), $d, $x), 'last month' => $f($d->modify('first day of last month'), $d->modify('last day of last month'), $x),
        'this year' => $f($d->modify('first day of january'), $d, $x), 'last year' => $f($d->modify('first day of january last year'), $d->modify('last day of december last year'), $x),
        default => (static function () use ($x, $d, $f): array { [$month, $year] = [strtok($x, ' '), strtok(' ')]; $a = new DateTimeImmutable('first day of ' . $month . ' ' . ($year === false ? $d->format('Y') : $year)); if ($year === false && $a > $d) { $a = $a->modify('-1 year'); } $b = $a->modify('last day of this month'); return $f($a, $b > $d && $a <= $d ? $d : $b, 'in ' . ucfirst($month) . ' ' . $a->format('Y')); })(),
    };
}
/** Buttons for the other periods of a figure. */
function chat_periods(string $now): array { $r = []; foreach (['today', 'yesterday', 'this week', 'this month', 'last month'] as $p) { if ($p !== $now) { $r[] = [ucfirst($p), $p]; } } return array_slice($r, 0, 4); }
/** "today, 27/12/2026", or "last month, 01/11/2026 to 30/11/2026". */
function chat_dates(array $when): string { return (preg_match('~^last \d~', $when[2]) ? 'in the ' : '') . $when[2] . ', ' . show_date($when[0]) . ($when[0] === $when[1] ? '' : ' to ' . show_date($when[1])); }
/** Works out a sum such as "15% of 2,400" or "(120 + 80) x 3", or returns null when the text is not one. */
function chat_sum(string $text): ?string
{
    $s = (string) preg_replace(['~^(please )?(what(s| is|\'s)?|how much is|calculate|compute|work out|solve)\s+~u', '~[\s=?.]+$~u', '~\b(ghs|cedis)\b|gh¢|gh₵|₵~u', '~(?<=\d),(?=\d{3})~', '~\bmultiplied by\b|\btimes\b|×|(?<=[\d)%])\s*x\s*(?=[\d(])~u', '~\bdivided by\b|÷~u', '~\bplus\b~u', '~\bminus\b|−|–~u', '~\s*\bper ?cent\b~u'], ['', '', '', '', '*', '/', '+', '-', '%'], mb_strtolower(trim($text)));
    // Dates, phone numbers and account numbers are not sums.
    if (mb_strlen($s) > 120 || preg_match('~^[\d.+\-*/()% of]+$~', $s) !== 1 || preg_match('~\d\)?\s*%?\s*([+\-*/]|of)\s*\(?-?\d|%\s*of~', $s) !== 1 || preg_match('~(?<![\d.])0\d|\d{1,4}([/-])\d{1,2}\1\d{1,4}|\d{16}|\bf|o(?!f)|[^%\s]\s*of~', $s)) { return null; }
    preg_match_all('~\d+(?:\.\d+)?|of|[+\-*/()%]~', $s, $m); if (implode('', $m[0]) !== str_replace(' ', '', $s)) { return null; } $w = $m[0]; $n = 0; $end = static fn() => throw new RangeException();
    // Each part gives its value and whether it was written as a percentage: 200 + 10% is 220.
    $sum = null; $one = static function () use (&$one, &$sum, &$n, $w, $end): array { $x = $w[$n++] ?? $end(); if ($x === '-') { $r = $one(); return [bcsub('0', $r[0], 14), $r[1]]; } if ($x === '(') { $r = [$sum()[0], false]; if (($w[$n++] ?? '') !== ')') { $end(); } } else { $r = [is_numeric($x) ? $x : $end(), false]; } if (($w[$n] ?? '') === '%') { $n++; $r = [bcdiv($r[0], '100', 14), true]; } return $r; };
    $times = static function () use ($one, &$n, $w): array { $r = $one(); while (in_array($w[$n] ?? '', ['*', '/', 'of'], true)) { $by = $w[$n++]; $x = $one(); $r = [$by === '/' ? bcdiv($r[0], $x[0], 14) : bcmul($r[0], $x[0], 14), false]; } return $r; };
    $sum = static function () use ($times, &$n, $w): array { $r = $times(); while (in_array($w[$n] ?? '', ['+', '-'], true)) { $by = $w[$n++]; $x = $times(); if ($x[1] && !$r[1]) { $x[0] = bcmul($r[0], $x[0], 14); } $r = [$by === '+' ? bcadd($r[0], $x[0], 14) : bcsub($r[0], $x[0], 14), $r[1] && $x[1]]; } return $r; };
    try { [$r] = $sum(); if ($n !== count($w)) { return null; } } catch (RangeException) { return null; } catch (DivisionByZeroError) { return 'Nothing can be divided by 0.'; }
    $minus = $r[0] === '-'; $exact = bcadd($r, $minus ? '-0.0000005' : '0.0000005', 6); $show = static function (string $x): string { $minus = $x[0] === '-'; [$a, $b] = [...explode('.', ltrim($x, '-')), '']; $b = rtrim($b, '0'); $a = strrev(implode(',', str_split(strrev($a), 3))); return ($minus && trim("$a$b", '0,') !== '' ? '-' : '') . $a . ($b === '' ? '' : ".$b"); };
    return preg_replace(['~\s*([+*/]|(?<=[\d)%]) ?-|\bof\b)\s*~', '~\*~', '~/~', '~ {2,}~'], [' $1 ', '×', '÷', ' '], trim((string) preg_replace_callback('~\d+(\.\d+)?~', static fn($m) => $show($m[0]), $s))) . ' = ' . $show($exact) . '.';
}
/** Answers what day or time it is, which day a date falls on, and how far away it is. */
function chat_clock(string $text, string $today): ?string
{
    $now = new DateTimeImmutable('now', new DateTimeZone($GLOBALS['kudixTimezone'] ?? 'Africa/Accra')); $q = rtrim(mb_strtolower(trim($text)), '?. '); $say = static fn(DateTimeImmutable $d): string => $d->format('l, j F Y');
    if (preg_match('~^(what(s| is|\'s)? )?(the )?(current )?time( is it)?( now)?$~', $q)) { return 'It is ' . $now->format('H:i') . ' on ' . $say($now) . '.'; }
    if (preg_match('~^(what(s| is|\'s)? )?(today(\'?s)? (date|day)|(the )?(date|day) (is it )?(today|now)|(the )?(current )?date|day is (it|today)|date is (it|today))( today)?$~', $q)) { return 'Today is ' . $say($now) . '.' . ($today !== $now->format('Y-m-d') ? ' The business date is ' . show_date($today) . '.' : ''); }
    if (preg_match('~^(?:what|which) day (?:of the week )?(?:is|was|will|does|did)(?: be)? (.+?)(?: be| fall(?: on)?)?$~', $q, $m)) { $far = ''; } elseif (preg_match('~^how (?:many days|long)(?: is it| are there| are left| is left)? (until|till|to|before|since)(?: the)? (.+)$~', $q, $m)) { $far = $m[1]; $m[1] = $m[2]; } else { return null; }
    $x = (string) preg_replace(['~(\d)(st|nd|rd|th)\b~', '~,~', '~^(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})$~'], ['$1', ' ', '$3-$2-$1'], trim($m[1])); $x = ['christmas' => '25 december', 'christmas day' => '25 december', 'new year' => '1 january', 'new years day' => '1 january', 'independence day' => '6 march'][str_replace("'", '', $x)] ?? $x;
    $month = '(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)'; if (!preg_match("~^(?:\\d{4}-\\d{1,2}-\\d{1,2}|\\d{1,2} (?:of )?$month(?: +\\d{4})?|$month \\d{1,2}(?: +\\d{4})?)$~", $x)) { return null; } $x = str_replace(' of ', ' ', $x); $p = date_parse($x); if ($p['warning_count'] + $p['error_count'] > 0) { return null; }
    $d = $now->setTime(0, 0)->setDate($p['year'] ?: (int) $now->format('Y'), $p['month'], $p['day']); $n = (int) $now->setTime(0, 0)->diff($d)->format('%r%a'); if (!$p['year'] && ($far === 'since' ? $n > 0 : $n < 0)) { $d = $d->modify($far === 'since' ? '-1 year' : '+1 year'); $n = (int) $now->setTime(0, 0)->diff($d)->format('%r%a'); }
    $far = $n === 0 ? 'today' : ($n > 0 ? 'in ' . number_format($n) . ($n === 1 ? ' day' : ' days') : number_format(-$n) . ($n === -1 ? ' day ago' : ' days ago')); return $say($d) . ' is ' . $far . '.';
}
function chat_send(array $answer): never
{
    while (ob_get_level() > 0) { ob_end_clean(); } header('Content-Type: application/json; charset=UTF-8'); header('Cache-Control: no-store');
    echo json_encode($answer, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE); exit;
}
/** The answer of a topic, with what the window needs to go on from there. */
function chat_answer(array $topic, string $text, string $today): array
{
    $a = $topic['answer']; if (!empty($topic['when'])) { $when = chat_period($text, $today) ?? chat_period('today', $today); $a = $a($when); $a['more'] ??= chat_periods($when[2]); } elseif (is_callable($a)) { $a = $a($text); }
    return (is_string($a) ? ['text' => $a] : $a) + ['last' => $topic['ask'], 'known' => true];
}
/**
 * Answers one request of the chat window. $x holds:
 *   hello, start: greeting and first suggestions; todo: function that returns what waits for this person as [text, page] pairs;
 *   first: function that looks at a message before the topics do; else: the same, when no topic fits; help: the answer when nothing does;
 *   tasks: name => function that gets what the person typed after the assistant asked for a name or number; forms: name => function that gets the fields of a small form;
 *   ai: function that answers any other question, or null when that is switched off; ideas: suggestions that go to it; today: the business date.
 * A function under 'first' marks an answer that found nothing with 'lost' => true, so that a longer question goes on to the AI.
 */
function chat_run(array $topics, array $x): never
{
    $x += ['start' => [], 'todo' => static fn(): array => [], 'first' => static fn(string $t): ?array => null, 'else' => static fn(string $t): ?array => null, 'tasks' => [], 'forms' => [], 'ai' => null, 'ideas' => []]; $start = $x['start']; $ai = $x['ai']; if ($ai !== null) { $start = [...array_slice($start, 0, 4), ...array_slice($x['ideas'], 0, 1)]; $x['hello'] .= ' You can also ask me about anything else.'; } $today = $x['today'];
    // An open page asks now and then how much is waiting. This does not count as activity of the person.
    if ($_SERVER['REQUEST_METHOD'] === 'GET' && live_request()) { chat_send(['todo' => $x['todo']()]); }
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') { redirect('dashboard.php'); }
    csrf_check(); $text = trim((string) preg_replace('/\s+/u', ' ', input('q', 500))); $plain = trim(mb_strtolower((string) preg_replace('/[^\p{L}\p{N} ]+/u', ' ', $text))); $do = input('do', 10); $want = input('want', 30); $named = array_column($topics, null, 'ask'); $last = $named[input('last', 200)] ?? null; $offer = array_slice($start, 0, 3);
    // A question typed exactly as it is listed counts as chosen from the list, whatever its capitals.
    foreach ($named as $q => $_) { if (mb_strtolower(rtrim((string) $q, '?')) === rtrim(mb_strtolower($text), '?. ')) { $text = (string) $q; break; } }
    // Asks the AI. When it cannot answer, the nearest questions about KUDIX are offered.
    $wide = static function (string $text, array $near = []) use ($ai, $offer): never { $a = $ai($text); if (empty($a['ai']) && empty($a['retry'])) { $a['more'] = $near === [] ? $offer : $near; } chat_send($a); };
    if ($do === 'hello') { unset($_SESSION['ai_talk'], $_SESSION['ai_names']); chat_send(['text' => $x['hello'], 'todo' => $x['todo'](), 'more' => $start, 'all' => array_keys($named)]); }
    if ($do === 'form') { $form = $x['forms'][input('form', 30)] ?? null; if ($form === null) { chat_send(['text' => 'That is no longer available. Ask me again.', 'more' => $offer]); } chat_send($form()); }
    if ($do === 'other' && $ai !== null && $text !== '') { $wide($text); }
    if ($do === 'other') { $rest = array_values(array_filter(chat_rank($text, $topics), static fn($r) => $r[0] >= .12 && $r[1]['ask'] !== ($last['ask'] ?? ''))); chat_send($rest === [] ? ['text' => 'Then I do not know it. Try other words, or ask a person.', 'more' => $offer] : ['text' => 'Sorry. Is it one of these?', 'more' => array_map(static fn($r) => $r[1]['ask'], array_slice($rest, 0, 4))]); }
    if ($text === '') { chat_send(['text' => 'Type a question, or choose one.', 'more' => $start]); }
    if ($ai !== null && in_array($text, $x['ideas'], true)) { $wide($text); }
    // The assistant asked for a name or number: this is the answer, unless it is plainly a new question.
    if (isset($x['tasks'][$want])) {
        if (preg_match('~^(cancel|stop|never ?mind|forget it|no|none|exit|quit)( thanks?| thank you)?$~u', $plain)) { chat_send(['text' => 'All right. What else can I do?', 'more' => $start]); }
        if (!isset($named[$text]) && !str_ends_with($text, '?') && preg_match('~^(how|why|what|who|where|when|which|is|are|do|does|can|show|find|calculate|help|deposit|withdraw(al)?|repay(ment)?|statement|apply|open|close) ~u', $plain . ' ') !== 1) { chat_send($x['tasks'][$want]($text)); }
    }
    if (preg_match('~^(hi|hello|hey|good (morning|afternoon|evening|day)|greetings|maakye|maaha|maadwo|akwaaba|ete sen)\b[\w ]{0,20}$~u', $plain) && chat_words($plain) !== [] && count(explode(' ', $plain)) < 5) { chat_send(['text' => $x['hello'], 'todo' => $x['todo'](), 'more' => $start]); }
    if (preg_match('~^((ok(ay)?|thanks?|thank you|medaase|bye|goodbye)\b[\w ]{0,25}|(great|good|nice|perfect)( \w+)?)$~u', $plain) && count(explode(' ', $plain)) < 6) { chat_send(['text' => 'You are welcome. Ask me anything else' . ($ai === null ? ' about KUDIX' : '') . '.']); }
    if (preg_match('~^(what (is|s)|whats|anything|is anything|show( me)?) ?(waiting|(my )?(to ?do|tasks?)( list)?|left)( for me)?( today| now)?$|^my (to ?do|tasks?)( list)?$|^what (should|must|do) i (do )?(now|next|today|first)$~u', $plain)) { $todo = $x['todo'](); chat_send($todo === [] ? ['text' => 'Nothing is waiting for you now.', 'more' => $offer] : ['text' => 'This is waiting for you:', 'todo' => $todo]); }
    if (preg_match('~^(please )?(help( me)?|what can (i|you) (do|ask|help|answer)\b.*|what (do|can) you know|menu|options)$~u', $plain)) { $role = $named['What can I do with my role?'] ?? null; chat_send($role !== null ? $role['answer']('') : ['text' => $x['hello'], 'more' => $start]); }
    if (preg_match('~\b(are you|you are) (a |an )?(human|person|robot|bot|ai|real|chatbot)\b|\bwho are you\b|\bwhat are you\b~u', $plain)) { chat_send(['text' => 'I am the KUDIX assistant, a program and not a person. I answer from the rules of this system and from records you may already see. ' . ($ai === null ? '' : 'Other questions are answered by Claude, an AI model of Anthropic, which can be wrong. ') . 'I cannot approve, pay or change anything.', 'more' => $start]); }
    if (!isset($named[$text]) && ($a = chat_sum($text) ?? chat_clock($text, $today)) !== null) { chat_send(['text' => $a]); }
    // "And last month?" goes on with the figure that was just shown.
    $when = chat_period($text, $today); $clean = $when === null ? $text : (string) preg_replace(CHAT_PERIODS, ' today ', mb_strtolower($text));
    if ($when !== null && !empty($last['when']) && array_diff(chat_words($clean), ['today']) === []) { chat_send(chat_answer($last, $text, $today)); }
    // Writing and translating is work for the AI, whatever names or numbers the text holds.
    if ($ai !== null && !isset($named[$text]) && preg_match('~^(please |kindly |can you |could you |help me (to )?)*(write (?!off)|rewrite |draft |compose |translate |reword |proofread )~u', $plain)) { $wide($text); }
    $long = count(explode(' ', $plain));
    if (($a = $x['first']($text)) !== null) { if ($ai === null || empty($a['lost'])) { chat_send($a); } if ($long < 4) { chat_send($a + ['guess' => true]); } }
    // A question that names a period is about a figure that has one.
    if ($when !== null) { foreach ($topics as &$x_t) { if (!empty($x_t['when'])) { $x_t['plus'] = ($x_t['plus'] ?? 0) + .12; } } unset($x_t); }
    $rank = isset($named[$text]) ? [[1, $named[$text]], ...array_filter(chat_rank($text, $topics), static fn($r) => $r[1]['ask'] !== $text)] : chat_rank($clean, $topics); $best = $rank[0][0] ?? 0;
    $near = array_map(static fn($r) => $r[1]['ask'], array_slice(array_filter($rank, static fn($r) => $r[0] >= .22), 0, 3));
    // With the AI at hand, an answer from here must fit nearly the whole question. What something is in general is no question about a page or a figure.
    if ($ai !== null && !isset($named[$text]) && ($long > 1 || $best < .22)) {
        $general = preg_match('~^(what (is|are) an? |define |explain |describe |(what is )?(the )?(meaning|definition) of )|\bmeans?\b|^(write|draft|compose|translate|summari[sz]e|suggest|recommend|compare|imagine)\b~u', $plain) === 1; $top = $rank[0][1]['kind'] ?? '';
        if ($best < .5 || $rank[0][2] < ($top === 'count' ? .6 : .7) || ($general && $top !== 'why')) { if ($best < .5 && $long < 5 && ($a = $x['else']($text)) !== null) { chat_send($a + ['guess' => true]); } $wide($text, $near); }
    }
    if ($best >= .5) {
        $a = chat_answer($rank[0][1], $text, $today);
        $a['more'] ??= array_values(array_map(static fn($r) => $r[1]['ask'], array_slice(array_filter($rank, static fn($r) => $r[0] >= .3 && $r[1]['ask'] !== $rank[0][1]['ask']), 0, 2))); if (!isset($named[$text])) { $a['guess'] = true; } chat_send($a);
    }
    if (($a = $x['else']($text)) !== null) { chat_send($a); }
    if ($best >= .22) { chat_send(['text' => 'I am not sure what you mean. Is it one of these?', 'more' => $near]); }
    chat_send($x['help'] + ['more' => $offer]);
}

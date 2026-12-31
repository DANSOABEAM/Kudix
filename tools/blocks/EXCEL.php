// The tables of a page as one Excel file. A page calls excel_page() before it reads its rights; the button stands at the end of the heading above the list.
// The file holds what the page shows this person, so the filters of the page count, and nobody gets more than they may see.

/** Lets this page be downloaded by people with one of the rights in $export. $views are the rights that decide what the page shows: a download never reaches further than the right to download. */
function excel_page(array $export, array $views): void
{
    $a = require_login(); $rank = ['own' => 1, 'branch' => 2, 'tenant' => 3, 'platform' => 4]; $may = array_values(array_filter($export, 'can')); $GLOBALS['kudixExcel'] = $may !== [];
    if ($_SERVER['REQUEST_METHOD'] !== 'POST' || input('do', 12) !== 'excel') { return; }
    csrf_check(); if ($may === []) { require_permission($export[0]); }
    $reach = max(array_map(static fn($p) => $rank[$a['permissions'][$p]] ?? 0, $may));
    foreach ($views as $v) { if (can($v) && ($rank[$a['permissions'][$v]] ?? 0) > $reach) { $GLOBALS['kudixAccount']['permissions'][$v] = (string) array_search($reach, $rank, true); } }
    // From here on the page is only read, as when it is opened.
    $_SERVER['REQUEST_METHOD'] = 'GET'; $_POST = []; define('KUDIX_EXCEL', true); set_time_limit(120); ob_start();
}
/** The button for the heading line above a list. It always stands last in that line. */
function excel_button(): string
{
    return empty($GLOBALS['kudixExcel']) ? '' : '<form method="post" class="k-excel k-noprint">' . csrf_field() . '<input type="hidden" name="do" value="excel"><button class="k-xls" title="Download this list for Excel"><i class="fa-solid fa-file-excel" aria-hidden="true"></i><span>Excel</span></button></form>';
}
/** The words of a cell: its first line, and what stands in smaller letters below it. An amount is given as a plain number, except in a heading. */
function excel_cell(DOMNode $cell, bool $head = false): array
{
    $say = static function (DOMNode $n) use (&$say): string {
        if ($n instanceof DOMText) { return (string) preg_replace('/\s+/u', ' ', $n->data); } if (!$n instanceof DOMElement) { return ''; }
        $class = ' ' . $n->getAttribute('class') . ' '; if (in_array($n->tagName, ['i', 'svg', 'button', 'script', 'select', 'img', 'details'], true) || $n->hasAttribute('hidden') || preg_match('~ (visually-hidden|k-noprint|k-avatar|k-face|btn) ~', $class) === 1) { return ''; }
        if ($n->tagName === 'input') { return in_array($n->getAttribute('type'), ['text', 'number', ''], true) ? $n->getAttribute('value') : ''; } if ($n->tagName === 'br') { return "\n"; }
        $t = ''; foreach ($n->childNodes as $x) { $t .= $say($x); } return in_array($n->tagName, ['div', 'p', 'small', 'li', 'form'], true) ? "\n$t\n" : $t;
    };
    $l = array_values(array_filter(array_map('trim', explode("\n", $say($cell))), static fn($x) => $x !== '')); if ($head) { return [implode(' ', $l), '']; }
    $plain = static fn(string $t): string => preg_match('/^(?:[A-Z]{3} )?(-?)(?:[A-Z]{3} )?(\d{1,3}(?:,\d{3})+|\d+)(\.\d{1,4})?$/', $t, $m) === 1 ? $m[1] . str_replace(',', '', $m[2]) . ($m[3] ?? '') : $t; return [$plain($l[0] ?? ''), $plain(implode(', ', array_slice($l, 1)))];
}
/** Called at the end of the page. Does nothing unless the page was asked for as a file. */
function excel_send(): void
{
    if (!defined('KUDIX_EXCEL')) { return; } $html = ''; while (ob_get_level() > 0) { $html = ob_get_clean() . $html; }
    $d = new DOMDocument(); @$d->loadHTML('<?xml encoding="UTF-8">' . $html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_COMPACT | LIBXML_PARSEHUGE); $x = new DOMXPath($d); $in = '//main[@id="content"]'; $rows = []; $first = null; $count = 0;
    foreach ($x->query($in . '//table[not(ancestor-or-self::*[@hidden or contains(concat(" ", @class, " "), " modal ") or contains(concat(" ", @class, " "), " k-noprint ")])]') as $table) {
        $lines = []; foreach ($x->query('.//tr', $table) as $tr) { $r = []; foreach ($tr->childNodes as $c) { if (!$c instanceof DOMElement || !in_array($c->tagName, ['td', 'th'], true)) { continue; } $r[] = excel_cell($c, $tr->parentNode->nodeName === 'thead'); for ($n = (int) $c->getAttribute('colspan'); $n > 1; $n--) { $r[] = ['', '']; } } $lines[] = [$r, $tr->parentNode->nodeName]; }
        $body = array_filter($lines, static fn($l) => $l[1] !== 'thead'); if ($body === []) { continue; } $wide = max(array_map(static fn($l) => count($l[0]), $lines)); $keep = [];
        // A column with nothing in it, or with the same link in every row and no heading, is left out. What stands below the first line of a cell gets a column of its own.
        $titles = array_values(array_filter($lines, static fn($l) => $l[1] === 'thead'))[0][0] ?? null;
        for ($n = 0; $n < $wide; $n++) { foreach ([0, 1] as $k) { $has = array_unique(array_filter(array_map(static fn($l) => $l[0][$n][$k] ?? '', $body), static fn($v) => $v !== '')); if (count($has) > ($k === 0 && $titles !== null && ($titles[$n][0] ?? '') === '' ? 1 : 0)) { $keep[] = [$n, $k]; } } }
        $name = $x->evaluate('string((preceding::*[self::h2 or self::h3 or self::summary][ancestor::main])[last()])', $table); $name = trim((string) preg_replace('/\s+/u', ' ', $name)); $head = null;
        foreach ($lines as $l) { $r = array_map(static fn($c) => $l[1] === 'thead' && $c[1] === 1 ? $l[0][$c[0]][0] . ', details' : ($l[0][$c[0]][$c[1]] ?? ''), $keep); if ($l[1] === 'thead') { $head = $r; continue; } if ($first === null) { $first = $head ?? $r; if ($name !== '') { $GLOBALS['kudixExcelName'] = $name; } if ($head === null) { continue; } $head = null; } elseif ($head !== null) { array_push($rows, [''], ['#' => 2, $name], ['#' => 1, ...$head]); $head = null; } $rows[] = $r + ($l[1] === 'tfoot' ? ['#' => 2] : []); $count++; }
    }
    $me = $GLOBALS['kudixAccount']; $code = basename((string) $_SERVER['SCRIPT_NAME'], '.php'); $used = array_filter($_GET, static fn($v, $k) => is_string($v) && $v !== '' && $k !== 'page', ARRAY_FILTER_USE_BOTH); $title = excel_cell($x->query("$in//h1")->item(0) ?? $d->createTextNode($code), true)[0]; $lead = trim($x->evaluate("string($in//*[contains(concat(' ', @class, ' '), ' k-lead ')])"));
    if (KUDIX_IS_TENANT) { q('INSERT INTO export_logs (tenant_id, user_id, report_code, format, filters, row_count, ip_address) VALUES (?,?,?,?,?,?,?)', [$me['tenant_id'], $me['id'], $code, 'xlsx', json_encode($used, JSON_INVALID_UTF8_SUBSTITUTE), $count, client_ip()]); }
    audit('page.exported', 'success', ['target_type' => 'page', 'target_id' => $code, 'after' => ['filters' => $used, 'rows' => $count]]); $all = (int) ($GLOBALS['kudixExcelAll'] ?? 0);
    send_excel(str_replace('_', '-', $code), array_values(array_filter([KUDIX_IS_TENANT ? (string) $me['tenant_name'] : 'KUDIX platform', $title, $lead, 'Made ' . local_time(gmdate('Y-m-d H:i:s')) . ' by ' . $me['full_name'], $all > 5000 ? 'Only the first 5,000 of ' . number_format($all) . ' rows. Choose fewer with the filters of the page.' : '', (string) ($GLOBALS['kudixExcelName'] ?? '')], static fn($v) => $v !== '')), $first ?? ['Nothing to show'], $rows);
}

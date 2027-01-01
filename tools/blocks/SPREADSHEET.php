// Excel and CSV files. Reads the first sheet of a workbook, and makes a workbook to fill in. Needs no PHP extension beyond the standard ones.

const SHEET_ROWS = 5001;

/** Reads one entry of a zip file whose listing was already checked. */
function zip_entry(string $zip, array $list, string $name): ?string
{
    if (!isset($list[$name])) { return null; }
    [$method, $crc, $packed, $size, $at] = $list[$name]; need($size <= 25 * 1024 * 1024, 'The workbook is too large. Save only the sheet you need.');
    need(substr($zip, $at, 4) === "PK\x03\x04" && strlen($zip) >= $at + 30, 'The Excel file is damaged.'); $h = unpack('vn/vx', $zip, $at + 26); $raw = substr($zip, $at + 30 + $h['n'] + $h['x'], $packed);
    $out = $method === 0 ? $raw : ($method === 8 ? @gzinflate($raw, max(1, $size)) : false); need(is_string($out) && strlen($out) === $size && crc32($out) === $crc, 'The Excel file is damaged.'); return $out;
}
/** Opens one XML part. Document types are refused, so a file can never pull in other content. */
function sheet_xml(string $xml): XMLReader
{
    need(!str_contains($xml, "\0") && stripos($xml, '<!DOCTYPE') === false && stripos($xml, '<!ENTITY') === false, 'The Excel file is not accepted. Save it again in Excel as a new workbook.');
    $r = new XMLReader(); need($r->XML($xml, null, LIBXML_NONET | LIBXML_COMPACT | LIBXML_NOERROR | LIBXML_NOWARNING), 'The Excel file is damaged.'); return $r;
}
/** Number as plain text: no exponent and no rounding noise. */
function sheet_number(string $v): string { if (preg_match('/^-?\d{1,15}(\.\d{1,8})?$/', $v)) { return $v; } if (!is_numeric($v)) { return $v; } $x = number_format((float) $v, 8, '.', ''); $x = rtrim(rtrim($x, '0'), '.'); return $x === '-0' || $x === '' ? '0' : $x; }
/**
 * Reads an uploaded .xlsx or .csv file. Returns [row number => [cell text, ...]] without empty rows. Dates come back as Y-m-d.
 * Formulas are never run: the value that Excel saved is used.
 */
function read_sheet(string $path): array
{
    $text = (string) file_get_contents($path); $rows = [];
    need(!str_starts_with($text, "\xD0\xCF\x11\xE0"), 'This is an old Excel file, or it has a password. In Excel choose Save as, then Excel workbook (.xlsx) without a password.');
    if (!str_starts_with($text, "PK\x03\x04")) {
        if (str_starts_with($text, "\xFF\xFE")) { $text = mb_convert_encoding(substr($text, 2), 'UTF-8', 'UTF-16LE'); } elseif (str_starts_with($text, "\xEF\xBB\xBF")) { $text = substr($text, 3); }
        need(!str_contains($text, "\0") && !str_starts_with($text, '%PDF') && !str_starts_with(ltrim($text), '<'), 'This is not an Excel or CSV file.'); if (!mb_check_encoding($text, 'UTF-8')) { $text = mb_convert_encoding($text, 'UTF-8', 'Windows-1252'); }
        $all = substr($text, 0, 4000); $sep = ','; foreach ([';', "\t"] as $x) { if (substr_count($all, $x) > substr_count($all, $sep)) { $sep = $x; } }
        $f = fopen('php://temp', 'r+'); fwrite($f, $text); rewind($f); $n = 0;
        while (($row = fgetcsv($f, null, $sep, '"', '')) !== false) { $n++; if ($row === [null] || trim(implode('', $row)) === '') { continue; } $rows[$n] = array_map(static fn($v) => trim((string) $v), array_slice($row, 0, 100)); need(count($rows) <= SHEET_ROWS, 'The file has more than 5,000 rows. Split it.'); }
        fclose($f); return $rows;
    }
    // The listing at the end of the zip file says where each part is.
    $end = strrpos(substr($text, -66000), "PK\x05\x06"); need($end !== false, 'The Excel file is damaged.'); $end += max(0, strlen($text) - 66000); need(strlen($text) >= $end + 22, 'The Excel file is damaged.');
    $e = unpack('vcount/Vsize/Vat', $text, $end + 10); $at = $e['at']; $list = []; need($e['count'] <= 2000, 'The workbook has too many parts.');
    for ($i = 0; $i < $e['count']; $i++) { need(substr($text, $at, 4) === "PK\x01\x02" && strlen($text) >= $at + 46, 'The Excel file is damaged.'); $h = unpack('vflag/vmethod/x4/Vcrc/Vpacked/Vsize/vname/vextra/vnote/x8/Vplace', $text, $at + 8); need(($h['flag'] & 1) === 0, 'The Excel file has a password. Save it without one.'); $list[substr($text, $at + 46, $h['name'])] = [$h['method'], $h['crc'], $h['packed'], $h['size'], $h['place']]; $at += 46 + $h['name'] + $h['extra'] + $h['note']; }
    $book = zip_entry($text, $list, 'xl/workbook.xml'); $links = zip_entry($text, $list, 'xl/_rels/workbook.xml.rels'); need($book !== null && $links !== null, 'This is not an Excel workbook (.xlsx).');
    // First visible sheet, and whether dates count from 1904.
    $id = null; $old = false; $r = sheet_xml($book); while (@$r->read()) { if ($r->nodeType !== XMLReader::ELEMENT) { continue; } if ($r->localName === 'workbookPr') { $old = in_array($r->getAttribute('date1904'), ['1', 'true'], true); } if ($r->localName === 'sheet' && $id === null && !in_array($r->getAttribute('state'), ['hidden', 'veryHidden'], true)) { $id = $r->getAttributeNs('id', 'http://schemas.openxmlformats.org/officeDocument/2006/relationships') ?? $r->getAttributeNs('id', 'http://purl.oclc.org/ooxml/officeDocument/relationships'); } }
    $file = null; $r = sheet_xml($links); while (@$r->read()) { if ($r->nodeType === XMLReader::ELEMENT && $r->localName === 'Relationship' && $r->getAttribute('Id') === $id && $r->getAttribute('TargetMode') !== 'External') { $to = (string) $r->getAttribute('Target'); $file = str_starts_with($to, '/') ? substr($to, 1) : 'xl/' . $to; } }
    $xml = $file === null ? null : zip_entry($text, $list, $file); need($xml !== null, 'The first sheet of the workbook could not be read.');
    // Shared texts, and which cell styles are dates.
    $shared = []; $part = zip_entry($text, $list, 'xl/sharedStrings.xml'); if ($part !== null) { $r = sheet_xml($part); $now = null; $skip = false; $whole = false; while (@$r->read()) { $n = $r->localName; if ($n === 'sst' && ($r->nodeType === XMLReader::END_ELEMENT || $r->isEmptyElement)) { $whole = true; } if ($r->nodeType === XMLReader::ELEMENT) { if ($n === 'si') { $now = ''; if ($r->isEmptyElement) { $shared[] = ''; $now = null; } } elseif ($n === 'rPh') { $skip = !$r->isEmptyElement; } elseif ($n === 't' && !$skip && $now !== null) { $now .= $r->readString(); } } elseif ($r->nodeType === XMLReader::END_ELEMENT) { if ($n === 'si') { $shared[] = (string) $now; $now = null; } elseif ($n === 'rPh') { $skip = false; } } } need($whole, 'The Excel file is damaged.'); }
    $own = []; $date = []; $part = zip_entry($text, $list, 'xl/styles.xml'); if ($part !== null) { $r = sheet_xml($part); $in = false; while (@$r->read()) { $n = $r->localName; if ($r->nodeType === XMLReader::ELEMENT) { if ($n === 'numFmt') { $own[(int) $r->getAttribute('numFmtId')] = (string) $r->getAttribute('formatCode'); } elseif ($n === 'cellXfs') { $in = true; } elseif ($n === 'xf' && $in) { $k = (int) $r->getAttribute('numFmtId'); $plain = strtolower(preg_replace('/"[^"]*"|\\\\.|\[[^\]]*\]/', '', $own[$k] ?? '')); $date[] = ($k >= 14 && $k <= 17) || $k === 22 || ($k >= 27 && $k <= 36) || ($k >= 50 && $k <= 58) || (isset($own[$k]) && preg_match('/[yd]|mmm/', $plain) === 1); } } elseif ($r->nodeType === XMLReader::END_ELEMENT && $n === 'cellXfs') { $in = false; } } }
    $r = sheet_xml($xml); $no = 0; $row = []; $col = -1; $type = 'n'; $style = 0; $v = ''; $whole = false;
    while (@$r->read()) {
        $n = $r->localName; if ($n === 'sheetData' && ($r->nodeType === XMLReader::END_ELEMENT || $r->isEmptyElement)) { $whole = true; break; }
        if ($r->nodeType === XMLReader::ELEMENT) {
            if ($n === 'row') { $no = (int) ($r->getAttribute('r') ?: $no + 1); $row = []; $col = -1; }
            elseif ($n === 'c') { $ref = (string) $r->getAttribute('r'); if (preg_match('/^([A-Z]{1,3})\d+$/', $ref, $m)) { $col = 0; foreach (str_split($m[1]) as $ch) { $col = $col * 26 + ord($ch) - 64; } $col--; } else { $col++; } $type = $r->getAttribute('t') ?? 'n'; $style = (int) $r->getAttribute('s'); $v = ''; }
            elseif (($n === 'v' && $type !== 'inlineStr') || ($n === 't' && $type === 'inlineStr')) { $v .= $r->readString(); }
        } elseif ($r->nodeType === XMLReader::END_ELEMENT) {
            if ($n === 'c' && $col >= 0 && $col < 100 && $v !== '') {
                if ($type === 's') { $v = $shared[(int) $v] ?? ''; } elseif ($type === 'b') { $v = $v === '1' ? 'Yes' : 'No'; } elseif ($type === 'd') { $v = substr($v, 0, 10); } elseif ($type === 'e') { $v = ''; }
                elseif ($type === 'n' && is_numeric($v)) { $days = (int) floor((float) $v); $v = ($date[$style] ?? false) && $days > 0 && $days < 2958466 ? (new DateTimeImmutable($old ? '1904-01-01' : ($days < 60 ? '1899-12-31' : '1899-12-30')))->modify("+$days days")->format('Y-m-d') : sheet_number($v); }
                $row[$col] = trim(mb_substr(mb_scrub($v, 'UTF-8'), 0, 2000));
            } elseif ($n === 'row' && trim(implode('', $row)) !== '') { $full = array_fill(0, max(array_keys($row)) + 1, ''); foreach ($row as $k => $x) { $full[$k] = $x; } $rows[$no] = $full; need(count($rows) <= SHEET_ROWS, 'The file has more than 5,000 rows. Split it.'); }
        }
    }
    need($whole, 'The Excel file is damaged.'); return $rows;
}
/** The uploaded file of a form field, checked, as its rows. */
function uploaded_sheet(string $field): array
{
    $f = $_FILES[$field] ?? null; need(is_array($f) && is_string($f['tmp_name'] ?? null) && ($f['error'] ?? 4) === UPLOAD_ERR_OK && is_uploaded_file($f['tmp_name']), 'Choose an Excel or CSV file.'); need($f['size'] > 0 && $f['size'] <= 2 * 1024 * 1024, 'The file can be at most 2 MB.');
    $rows = read_sheet($f['tmp_name']); need($rows !== [], 'The file is empty.'); return $rows;
}
/** A date as people and banks write it, days first. Returns Y-m-d or null. */
function sheet_date(string $v): ?string
{
    $v = trim(preg_replace('/\s+\d{1,2}:\d{2}.*$/', '', trim($v)));
    foreach (['!Y-m-d', '!d/m/Y', '!j/n/Y', '!d-m-Y', '!d.m.Y', '!d M Y', '!j M Y', '!d-M-Y', '!j-M-Y', '!d-M-y', '!d/m/y', '!M j, Y', '!d F Y'] as $f) { $d = DateTimeImmutable::createFromFormat($f, $v); $x = DateTimeImmutable::getLastErrors(); if ($d !== false && ($x === false || $x['warning_count'] === 0) && $d->format('Y') >= '1900') { return $d->format('Y-m-d'); } }
    return null;
}
/** Heading text without case, brackets and punctuation, to compare with known names. */
function sheet_head(string $h): string { return trim(preg_replace('/[^a-z0-9]+/', ' ', strtolower(preg_replace('/\(.*?\)/', ' ', $h)))); }
/**
 * Finds the heading row and returns [column key => position, rows below it]. $known is [key => accepted headings]; the keys in $must are required.
 */
function sheet_table(array $rows, array $known, array $must): array
{
    foreach (array_slice($rows, 0, 40, true) as $n => $row) {
        $at = []; foreach ($row as $i => $h) { $h = sheet_head($h); foreach ($known as $k => $names) { if (!isset($at[$k]) && in_array($h, $names, true)) { $at[$k] = $i; break; } } }
        if (array_diff($must, array_keys($at)) === []) { return [$at, array_filter($rows, static fn($x) => $x > $n, ARRAY_FILTER_USE_KEY)]; }
    }
    throw new DomainException('The heading row was not found. Download the example file and keep its headings.');
}
/**
 * Sends a workbook to fill in. $columns is [heading => [width, list of choices or null]]; $notes are lines for a second sheet. Cells are text, so numbers keep their first zero.
 */
function send_template(string $file, array $columns, array $notes, array $example = []): never
{
    $x = static fn(string $v): string => htmlspecialchars($v, ENT_XML1 | ENT_QUOTES, 'UTF-8'); $name = static function (int $i): string { $s = ''; for ($i++; $i > 0; $i = intdiv($i - 1, 26)) { $s = chr(65 + ($i - 1) % 26) . $s; } return $s; };
    $row = static function (int $n, array $cells, int $style) use ($x, $name): string { $o = ''; foreach (array_values($cells) as $i => $v) { $o .= '<c r="' . $name($i) . $n . '" s="' . $style . '" t="inlineStr"><is><t xml:space="preserve">' . $x((string) $v) . '</t></is></c>'; } return '<row r="' . $n . '">' . $o . '</row>'; };
    $ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'; $head = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n"; $cols = ''; $lists = ''; $many = 0; $i = 0;
    foreach ($columns as [$wide, $pick]) { $cols .= '<col min="' . ($i + 1) . '" max="' . ($i + 1) . '" width="' . $wide . '" style="1" customWidth="1"/>'; $f = $pick === null ? '' : implode(',', $pick); if ($pick !== null && $pick !== [] && strlen($f) < 250 && !str_contains(implode('', $pick), ',')) { $many++; $lists .= '<dataValidation type="list" allowBlank="1" showErrorMessage="1" sqref="' . $name($i) . '2:' . $name($i) . '5000"><formula1>"' . $x(str_replace('"', '""', $f)) . '"</formula1></dataValidation>'; } $i++; }
    $files = ['[Content_Types].xml' => $head . '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>',
        '_rels/.rels' => $head . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        'xl/workbook.xml' => $head . '<workbook ' . $ns . ' xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Fill in" sheetId="1" r:id="rId1"/><sheet name="Notes" sheetId="2" r:id="rId2"/></sheets></workbook>',
        'xl/_rels/workbook.xml.rels' => $head . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>',
        'xl/styles.xml' => $head . '<styleSheet ' . $ns . '><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF046B94"/></patternFill></fill></fills><borders count="1"><border/></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/><xf numFmtId="49" fontId="1" fillId="2" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1"/></cellXfs></styleSheet>',
        'xl/worksheets/sheet1.xml' => $head . '<worksheet ' . $ns . '><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>' . $cols . '</cols><sheetData>' . $row(1, array_keys($columns), 2) . implode('', array_map(static fn($n, $r) => $row($n + 2, $r, 1), array_keys($example), $example)) . '</sheetData>' . ($many > 0 ? '<dataValidations count="' . $many . '">' . $lists . '</dataValidations>' : '') . '</worksheet>',
        'xl/worksheets/sheet2.xml' => $head . '<worksheet ' . $ns . '><cols><col min="1" max="1" width="110" customWidth="1"/></cols><sheetData>' . implode('', array_map(static fn($n, $v) => $row($n + 1, [$v], 0), array_keys($notes), $notes)) . '</sheetData></worksheet>'];
    send_workbook($file, $files);
}
/** Packs the parts of a workbook and sends it. */
function send_workbook(string $file, array $files): never
{
    $body = $index = ''; $n = 0; foreach ($files as $k => $v) { $meta = pack('vvvvVVVvv', 20, 0, 0, 0, 0x5A21, crc32($v), strlen($v), strlen($v), strlen($k)); $meta = pack('vvvvv', 20, 0, 0, 0, 0x5A21) . pack('VVVvv', crc32($v), strlen($v), strlen($v), strlen($k), 0); $index .= "PK\x01\x02" . pack('v', 20) . $meta . pack('vvvVV', 0, 0, 0, 0, strlen($body)) . $k; $body .= "PK\x03\x04" . $meta . $k . $v; $n++; }
    $out = $body . $index . "PK\x05\x06" . pack('vvvvVVv', 0, 0, $n, $n, strlen($index), strlen($body), 0);
    while (ob_get_level() > 0) { ob_end_clean(); } header('Content-Type: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'); header('Content-Disposition: attachment; filename="' . $file . '.xlsx"'); header('Content-Length: ' . strlen($out)); echo $out; exit;
}
/** The institution's logo and the KUDIX logo for the top of an Excel file: the parts of the workbook, and what the sheet and the list of types need. */
function sheet_logos(): array
{
    $pics = []; $own = KUDIX_PORTAL === 'platform' ? null : ($GLOBALS['kudixAccount']['logo_path'] ?? null);
    foreach ([[$own === null ? '' : KUDIX_PRIVATE_DIR . '/uploads/' . $own, (string) ($GLOBALS['kudixAccount']['tenant_name'] ?? '')], [dirname(__DIR__) . '/assets/images/logo.png', 'KUDIX Micro Banking']] as [$f, $name]) { $s = $f !== '' && is_file($f) ? @getimagesize($f) : false; if ($s !== false && in_array($s[2], [IMAGETYPE_PNG, IMAGETYPE_JPEG], true)) { $k = min(140 / $s[0], 44 / $s[1]); $pics[] = [$f, $s[2] === IMAGETYPE_PNG ? 'png' : 'jpeg', (int) max(1, $s[0] * $k), (int) max(1, $s[1] * $k), $name]; } }
    if ($pics === []) { return [[], '', '']; } $xml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n"; $rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'; $pack = 'http://schemas.openxmlformats.org/package/2006/relationships'; $x = 8; $draw = $links = ''; $files = []; $types = [];
    foreach ($pics as $n => [$f, $type, $w, $h, $name]) {
        $n++; $files["xl/media/image$n.$type"] = (string) file_get_contents($f); $types[$type] = '<Default Extension="' . $type . '" ContentType="image/' . $type . '"/>'; $links .= '<Relationship Id="rId' . $n . '" Type="' . $rel . '/image" Target="../media/image' . $n . '.' . $type . '"/>';
        $draw .= '<xdr:absoluteAnchor><xdr:pos x="' . $x * 9525 . '" y="' . intdiv(64 - $h, 2) * 9525 . '"/><xdr:ext cx="' . $w * 9525 . '" cy="' . $h * 9525 . '"/><xdr:pic><xdr:nvPicPr><xdr:cNvPr id="' . ($n + 1) . '" name="Logo ' . $n . '" descr="' . htmlspecialchars($name, ENT_XML1 | ENT_QUOTES, 'UTF-8') . '"/><xdr:cNvPicPr><a:picLocks noChangeAspect="1"/></xdr:cNvPicPr></xdr:nvPicPr><xdr:blipFill><a:blip r:embed="rId' . $n . '"/><a:stretch><a:fillRect/></a:stretch></xdr:blipFill><xdr:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="' . $w * 9525 . '" cy="' . $h * 9525 . '"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></xdr:spPr></xdr:pic><xdr:clientData/></xdr:absoluteAnchor>'; $x += $w + 24;
    }
    return [['xl/worksheets/_rels/sheet1.xml.rels' => $xml . '<Relationships xmlns="' . $pack . '"><Relationship Id="rId1" Type="' . $rel . '/drawing" Target="../drawings/drawing1.xml"/></Relationships>', 'xl/drawings/drawing1.xml' => $xml . '<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="' . $rel . '">' . $draw . '</xdr:wsDr>', 'xl/drawings/_rels/drawing1.xml.rels' => $xml . '<Relationships xmlns="' . $pack . '">' . $links . '</Relationships>'] + $files,
        '<drawing xmlns:r="' . $rel . '" r:id="rId1"/>', implode('', $types) . '<Override PartName="/xl/drawings/drawing1.xml" ContentType="application/vnd.openxmlformats-officedocument.drawing+xml"/>'];
}
/** Sends rows as an Excel file. Both logos stand above them. Numbers stay numbers, so they can be added up. Every other cell is plain text, never a formula. Long numbers without a point, such as account numbers, stay text. $about are the lines above the heading. A row with '#' => 1 looks like the heading, one with '#' => 2 is bold. $paper holds the widths of the columns: with it the sheet is laid out for printing, on A4 across, one page wide, with lines around the cells and the heading on every page. */
function send_sheet(string $file, array $about, array $head, array $rows, ?array $paper = null): never
{
    $x = static fn(string $v): string => htmlspecialchars((string) preg_replace('/[^\x09\x0A\x0D\x20-\x{D7FF}\x{E000}-\x{FFFD}\x{10000}-\x{10FFFF}]/u', '', $v), ENT_XML1 | ENT_QUOTES, 'UTF-8'); $name = static function (int $i): string { $s = ''; for ($i++; $i > 0; $i = intdiv($i - 1, 26)) { $s = chr(65 + ($i - 1) % 26) . $s; } return $s; };
    $wide = array_map(static fn($h) => mb_strlen((string) $h), array_values($head)); $n = 0; $line = static function (array $cells, int $style) use ($x, $name, &$n, &$wide): string {
        $o = ''; $n++; foreach (array_values($cells) as $i => $v) { $v = (string) $v; if ($style !== 2) { $wide[$i] = min(45, max($wide[$i] ?? 0, mb_strlen($v))); } $number = $style === 0 && preg_match('/^-?(0|[1-9]\d{0,8}|(0|[1-9]\d{0,13})\.\d{1,4})$/', $v) === 1; $o .= '<c r="' . $name($i) . $n . '" s="' . ($number ? (str_contains($v, '.') ? 3 : 0) : ($style === 0 ? 0 : $style)) . '"' . ($number ? '><v>' . $v . '</v>' : ' t="inlineStr"><is><t xml:space="preserve">' . $x($v) . '</t></is>') . '</c>'; } return '<row r="' . $n . '">' . $o . '</row>'; };
    // For paper every cell has lines, long text goes on in the next line, and each row is as high as its longest cell needs.
    $ruled = static function (array $cells, int $style) use ($x, $name, $paper, &$n): string {
        $o = ''; $n++; $high = 1; foreach (array_values($cells) as $i => $v) { $v = (string) $v; $room = max(3, (int) ($paper[$i] ?? 12) - 1); $high = max($high, array_sum(array_map(static fn($p) => max(1, (int) ceil(mb_strlen($p) / $room)), explode("\n", $v)))); $number = $style !== 1 && preg_match('/^-?(0|[1-9]\d{0,8}|(0|[1-9]\d{0,13})\.\d{1,4})$/', $v) === 1; $s = $style === 1 ? 4 : ($number ? (str_contains($v, '.') ? 6 : 7) : 5) + ($style === 2 ? 3 : 0); $o .= '<c r="' . $name($i) . $n . '" s="' . $s . '"' . ($number ? '><v>' . $v . '</v>' : ' t="inlineStr"><is><t xml:space="preserve">' . $x($v) . '</t></is>') . '</c>'; } return '<row r="' . $n . '" ht="' . ($high * 15 + 3) . '" customHeight="1">' . $o . '</row>'; };
    [$extra, $drawing, $types] = sheet_logos(); $body = ''; if ($extra !== []) { $n++; $body = '<row r="1" ht="50" customHeight="1"/>'; } foreach ($about as $a) { $body .= $line([$a], 2); } if ($about !== []) { $n++; } $body .= $paper !== null ? $ruled($head, 1) : $line($head, 1); $top = $n; foreach ($rows as $r) { $style = $r['#'] ?? 0; unset($r['#']); $body .= $paper !== null ? $ruled($r, $style) : $line($r, $style); } if ($paper !== null) { $wide = array_map(static fn($w) => $w - 3, $paper); }
    $cols = ''; foreach ($wide as $i => $w) { $cols .= '<col min="' . ($i + 1) . '" max="' . ($i + 1) . '" width="' . ($w + 3) . '" customWidth="1"/>'; } $ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'; $xml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n"; $rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'; $app = 'application/vnd.openxmlformats-officedocument.spreadsheetml';
    send_workbook($file, ['[Content_Types].xml' => $xml . '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>' . preg_replace('~<Override.*~', '', $types) . '<Override PartName="/xl/workbook.xml" ContentType="' . $app . '.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="' . $app . '.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="' . $app . '.styles+xml"/>' . ($types === '' ? '' : strstr($types, '<Override')) . '</Types>',
        '_rels/.rels' => $xml . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="' . $rel . '/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        'xl/workbook.xml' => $xml . '<workbook ' . $ns . ' xmlns:r="' . $rel . '"><sheets><sheet name="Report" sheetId="1" r:id="rId1"/></sheets>' . ($paper === null ? '' : '<definedNames><definedName name="_xlnm.Print_Titles" localSheetId="0">Report!$' . $top . ':$' . $top . '</definedName></definedNames>') . '</workbook>',
        'xl/_rels/workbook.xml.rels' => $xml . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="' . $rel . '/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="' . $rel . '/styles" Target="styles.xml"/></Relationships>',
        'xl/styles.xml' => $xml . '<styleSheet ' . $ns . '><fonts count="3"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF046B94"/></patternFill></fill></fills><borders count="2"><border/><border>' . implode('', array_map(static fn($b) => '<' . $b . ' style="thin"><color rgb="FF9FB6C3"/></' . $b . '>', ['left', 'right', 'top', 'bottom'])) . '<diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="11"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/><xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/><xf numFmtId="4" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>'
            . '<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>' . implode('', array_map(static fn($f) => '<xf numFmtId="0" fontId="' . $f . '" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf><xf numFmtId="4" fontId="' . $f . '" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyBorder="1" applyAlignment="1"><alignment vertical="center"/></xf><xf numFmtId="0" fontId="' . $f . '" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>', [0, 2])) . '</cellXfs></styleSheet>',
        'xl/worksheets/sheet1.xml' => $xml . '<worksheet ' . $ns . '>' . ($paper === null ? '' : '<sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>') . '<sheetViews><sheetView workbookViewId="0"><pane ySplit="' . $top . '" topLeftCell="A' . ($top + 1) . '" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>' . $cols . '</cols><sheetData>' . $body . '</sheetData>' . ($paper === null ? '' : '<printOptions horizontalCentered="1"/><pageMargins left="0.4" right="0.4" top="0.45" bottom="0.6" header="0.3" footer="0.3"/><pageSetup paperSize="9" orientation="landscape" fitToWidth="1" fitToHeight="0"/><headerFooter><oddFooter>&amp;L' . $x(str_replace('&', '&&', (string) ($about[0] ?? ''))) . '&amp;RPage &amp;P of &amp;N</oddFooter></headerFooter>') . $drawing . '</worksheet>'] + $extra);
}
/** Sends a list as an Excel file, or as a CSV file when it is very long. */
function send_excel(string $file, array $about, array $head, iterable $rows): never
{
    $rows = is_array($rows) ? $rows : iterator_to_array($rows, false); if (count($rows) > 20000) { send_csv($file, $about, $head, $rows); } send_sheet($file . '-' . gmdate('Ymd-His'), $about, $head, $rows);
}

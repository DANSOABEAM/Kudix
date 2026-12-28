// Secure uploads. Files are stored outside the web root and served only by download.php.

const KUDIX_UPLOAD_TYPES = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'application/pdf' => 'pdf'];

/** Checks content, not the name or type claimed by the browser. Returns [mime, safe bytes]. */
function validate_upload(string $path, array $allowed, int $maxBytes): array
{
    $size = filesize($path);
    if ($size === false || $size === 0) { throw new DomainException('The file is empty.'); }
    if ($size > $maxBytes) { throw new DomainException('The file is larger than ' . round($maxBytes / 1048576, 1) . ' MB.'); }
    $mime = (string) (new finfo(FILEINFO_MIME_TYPE))->file($path);
    if (!isset(KUDIX_UPLOAD_TYPES[$mime]) || !in_array($mime, $allowed, true)) { throw new DomainException('This file type is not accepted.'); }
    $bytes = (string) file_get_contents($path);
    if ($mime === 'application/pdf') {
        if (!str_starts_with($bytes, '%PDF-') || !str_contains(substr($bytes, -2048), '%%EOF')) { throw new DomainException('The PDF is damaged or incomplete.'); }
        if (preg_match('~/(JavaScript|JS|Launch|EmbeddedFile|OpenAction)\b~', $bytes)) { throw new DomainException('PDFs with scripts, attachments or automatic actions are not accepted.'); }
        return [$mime, $bytes];
    }
    // Images are redrawn, which removes hidden content and location data. A server without the gd extension keeps only the parts that draw the picture.
    $info = @getimagesize($path);
    if ($info === false || $info[0] < 1 || $info[1] < 1 || $info[0] * $info[1] > 40000000) { throw new DomainException('The image is damaged or too large.'); }
    if (!function_exists('imagecreatefromstring')) { return [$mime, $mime === 'image/png' ? clean_png($bytes) : clean_jpeg($bytes)]; }
    $img = @imagecreatefromstring($bytes);
    if ($img === false) { throw new DomainException('The image is damaged.'); }
    if ($mime === 'image/jpeg' && ($turn = [3 => 180, 6 => 270, 8 => 90][photo_turn($bytes)] ?? 0) !== 0) { $img = imagerotate($img, $turn, 0); }
    ob_start();
    if ($mime === 'image/png') { imagesavealpha($img, true); imagepng($img, null, 6); } else { imagejpeg($img, null, 88); }
    return [$mime, (string) ob_get_clean()];
}
/** Rebuilds a PNG from the parts that draw it. Texts, dates, profiles and anything after the picture are left out, and the pixels must fit the stated size exactly. */
function clean_png(string $bytes): string
{
    $bad = static fn(): never => throw new DomainException('The image is damaged. Save it again as PNG or JPG and try once more.');
    if (!str_starts_with($bytes, "\x89PNG\r\n\x1a\n")) { $bad(); } $at = 8; $size = strlen($bytes); $head = null; $data = ''; $parts = []; $end = false;
    while (!$end && $at + 12 <= $size) {
        $n = unpack('N', $bytes, $at)[1]; $type = substr($bytes, $at + 4, 4); if ($n > $size - $at - 12) { $bad(); } $body = substr($bytes, $at + 8, $n);
        if (unpack('N', $bytes, $at + 8 + $n)[1] !== crc32($type . $body) || ($head === null) !== ($type === 'IHDR')) { $bad(); } $at += 12 + $n;
        if ($type === 'IHDR') { if ($n !== 13) { $bad(); } $head = $body; } elseif ($type === 'IDAT') { $data .= $body; } elseif ($type === 'IEND') { $end = true; }
        elseif ($type === 'PLTE' || $type === 'tRNS') { if ($data !== '' || isset($parts[$type]) || $n < 1 || $n > ($type === 'PLTE' ? 768 : 256) || ($type === 'PLTE' && $n % 3 !== 0)) { $bad(); } $parts[$type] = $body; }
        elseif (ctype_upper($type[0])) { $bad(); }
    }
    if (!$end || $head === null || $data === '') { $bad(); } $h = unpack('Nw/Nh/Cbits/Ccolor/Cpack/Cfilter/Clace', $head); $channels = [0 => 1, 2 => 3, 3 => 1, 4 => 2, 6 => 4][$h['color']] ?? 0; $depths = [0 => [1, 2, 4, 8, 16], 2 => [8, 16], 3 => [1, 2, 4, 8], 4 => [8, 16], 6 => [8, 16]][$h['color']] ?? [];
    if ($h['w'] < 1 || $h['h'] < 1 || $h['w'] * $h['h'] > 40000000 || !in_array($h['bits'], $depths, true) || $h['pack'] !== 0 || $h['filter'] !== 0 || $h['lace'] > 1 || ($h['color'] === 3 && !isset($parts['PLTE']))) { $bad(); } if (in_array($h['color'], [0, 4], true)) { unset($parts['PLTE']); } if ($h['color'] > 3) { unset($parts['tRNS']); }
    $rows = static fn(int $w, int $r): int => $w > 0 && $r > 0 ? $r * (1 + intdiv($w * $channels * $h['bits'] + 7, 8)) : 0; $want = 0;
    foreach ($h['lace'] === 0 ? [[0, 0, 1, 1]] : [[0, 0, 8, 8], [4, 0, 8, 8], [0, 4, 4, 8], [2, 0, 4, 4], [0, 2, 2, 4], [1, 0, 2, 2], [0, 1, 1, 2]] as [$x, $y, $dx, $dy]) { $want += $rows(intdiv($h['w'] - $x + $dx - 1, $dx), intdiv($h['h'] - $y + $dy - 1, $dy)); }
    // Unpacked piece by piece, so that a small file that claims to be huge cannot fill the memory.
    $z = inflate_init(ZLIB_ENCODING_DEFLATE); $got = 0; foreach (str_split($data, 8192) as $piece) { $out = @inflate_add($z, $piece); if ($out === false) { $bad(); } $got += strlen($out); if ($got > $want) { $bad(); } if (inflate_get_status($z) === ZLIB_STREAM_END) { break; } }
    if ($got !== $want || inflate_get_status($z) !== ZLIB_STREAM_END) { $bad(); } $data = substr($data, 0, inflate_get_read_len($z));
    $part = static fn(string $type, string $body): string => pack('N', strlen($body)) . $type . $body . pack('N', crc32($type . $body));
    return "\x89PNG\r\n\x1a\n" . $part('IHDR', $head) . (isset($parts['PLTE']) ? $part('PLTE', $parts['PLTE']) : '') . (isset($parts['tRNS']) ? $part('tRNS', $parts['tRNS']) : '') . $part('IDAT', $data) . $part('IEND', '');
}
/** Rebuilds a JPG from the parts that draw it. Location, camera, comments, small copies and anything after the picture are left out. Only how the phone was held is kept. */
function clean_jpeg(string $bytes): string
{
    $bad = static fn(): never => throw new DomainException('The image is damaged. Save it again as PNG or JPG and try once more.');
    if (!str_starts_with($bytes, "\xFF\xD8\xFF")) { $bad(); } $size = strlen($bytes); $at = 2; $out = ''; $frame = null; $scans = 0; $tables = 0; $done = false;
    while (!$done) {
        while ($at < $size && $bytes[$at] === "\xFF" && $at + 1 < $size && $bytes[$at + 1] === "\xFF") { $at++; } if ($at + 2 > $size || $bytes[$at] !== "\xFF") { $bad(); } $mark = ord($bytes[$at + 1]); $at += 2;
        if ($mark === 0xD9) { $done = true; break; } if ($at + 2 > $size) { $bad(); } $n = unpack('n', $bytes, $at)[1]; if ($n < 2 || $at + $n > $size) { $bad(); } $body = substr($bytes, $at + 2, $n - 2); $at += $n;
        if ($mark >= 0xE0 && $mark <= 0xEF || $mark === 0xFE) { if ($mark === 0xEE && str_starts_with($body, 'Adobe') && strlen($body) >= 12) { $out .= "\xFF\xEE\x00\x0E" . substr($body, 0, 12); } continue; }
        if (in_array($mark, [0xC0, 0xC1, 0xC2], true)) { if ($frame !== null || strlen($body) < 6) { $bad(); } $frame = unpack('Cbits/nh/nw/Cparts', $body); if ($frame['bits'] !== 8 || $frame['w'] < 1 || $frame['h'] < 1 || $frame['w'] * $frame['h'] > 40000000 || !in_array($frame['parts'], [1, 3, 4], true) || strlen($body) !== 6 + 3 * $frame['parts']) { $bad(); } }
        elseif (!in_array($mark, [0xDB, 0xC4, 0xDD, 0xDA], true) || ($mark === 0xDD && $n !== 4)) { $bad(); } $tables += $mark === 0xDB || $mark === 0xC4 ? 1 : 0;
        $out .= "\xFF" . chr($mark) . pack('n', $n) . $body;
        if ($mark === 0xDA) {
            if ($frame === null || $tables < 1 || ++$scans > 200) { $bad(); }
            // The packed pixels end at the first marker that is not part of them.
            $to = $at; do { $to = strpos($bytes, "\xFF", $to); if ($to === false || $to + 1 >= $size) { $bad(); } $x = ord($bytes[$to + 1]); $inside = $x === 0 || ($x >= 0xD0 && $x <= 0xD7); $to += $inside ? 2 : 0; } while ($inside);
            if ($to === $at) { $bad(); } $out .= substr($bytes, $at, $to - $at); $at = $to;
        }
    }
    if ($scans < 1) { $bad(); } $turn = photo_turn($bytes);
    return "\xFF\xD8" . (in_array($turn, [3, 6, 8], true) ? "\xFF\xE1\x00\x22Exif\0\0MM\0\x2A\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0" . chr($turn) . "\0\0\0\0\0\0" : '') . $out . "\xFF\xD9";
}
/** How a phone was held: 1 upright, 3 upside down, 6 or 8 on its side. Redrawing removes this note, so the picture itself is turned. */
function photo_turn(string $jpeg): int
{
    $at = strpos(substr($jpeg, 0, 65536), "Exif\0\0"); if ($at === false) { return 1; }
    $x = substr($jpeg, $at + 6, 4096); $big = str_starts_with($x, 'MM'); if (strlen($x) < 14 || (!$big && !str_starts_with($x, 'II'))) { return 1; }
    $two = static fn(int $o): int => strlen($x) >= $o + 2 ? unpack($big ? 'n' : 'v', $x, $o)[1] : 0; $start = unpack($big ? 'N' : 'V', $x, 4)[1]; if ($start > 4000) { return 1; }
    for ($n = 0, $all = min(60, $two($start)); $n < $all; $n++) { if ($two($start + 2 + $n * 12) === 0x0112) { return $two($start + 10 + $n * 12); } }
    return 1;
}
/** Whether a form came with a chosen file. */
function file_chosen(string $name): bool { return is_array($_FILES[$name] ?? null) && ($_FILES[$name]['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE; }
/** Stores a logo for an institution, inside its own folder. */
function store_logo(int $tenantId): string { return store_upload($_FILES['logo'], $tenantId, 'logo', ['image/png', 'image/jpeg'], 2097152)['storage_path']; }
/** Removes a stored file and its small copy. */
function drop_upload(?string $path): void { foreach ($path === null ? [] : [$path, $path . '.small'] as $p) { if (is_file(KUDIX_PRIVATE_DIR . '/uploads/' . $p)) { @unlink(KUDIX_PRIVATE_DIR . '/uploads/' . $p); } } }
/** Stores one uploaded file and returns its details for the database. */
function store_upload(array $file, int $tenantId, string $folder, array $allowed, int $maxBytes): array
{
    if (($file['error'] ?? null) !== UPLOAD_ERR_OK || !is_string($file['tmp_name'] ?? null) || !is_uploaded_file($file['tmp_name'])) { throw new DomainException('The file did not upload. Please choose it again.'); }
    if (!preg_match('/^[a-z_]{1,40}$/', $folder)) { throw new InvalidArgumentException('Invalid upload folder'); }
    [$mime, $bytes] = validate_upload($file['tmp_name'], $allowed, $maxBytes);
    $relative = "t$tenantId/$folder/" . bin2hex(random_bytes(16)) . '.' . KUDIX_UPLOAD_TYPES[$mime];
    $full = KUDIX_PRIVATE_DIR . '/uploads/' . $relative;
    if (!is_dir(dirname($full)) && !@mkdir(dirname($full), 0700, true) && !is_dir(dirname($full))) { throw new RuntimeException('Upload folder is not writable'); }
    if (file_put_contents($full, $bytes, LOCK_EX) !== strlen($bytes)) { throw new RuntimeException('Upload could not be saved'); }
    return ['storage_path' => $relative, 'original_name' => mb_substr(basename(mb_scrub((string) $file['name'], 'UTF-8')), 0, 255), 'mime_type' => $mime, 'size_bytes' => strlen($bytes), 'sha256' => hash('sha256', $bytes)];
}

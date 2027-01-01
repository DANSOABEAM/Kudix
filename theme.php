<?php
declare(strict_types=1);
/**
 * KUDIX MICRO BANKING: theme.php
 * The shared styles and background drawings in the colour that an institution chose, so that its colour reaches every part of every page.
 * Every sea-blue shade is changed to the same shade of the chosen colour. Red, green and amber keep their meaning and stay as they are.
 * It answers with static files of its own list only, holds no data and needs no sign-in. Browsers keep the answer, because its address changes with the colour and with the file.
 */
const THEME_FILES = ['kudix.css' => 'assets/css/kudix.css', 'chat.css' => 'assets/css/chat.css', 'contours.svg' => 'assets/images/contours.svg', 'flow.svg' => 'assets/images/flow.svg', 'wave.svg' => 'assets/images/wave.svg'];
const THEME_BASE = '006d97'; // the main sea blue of KUDIX, which becomes exactly the chosen colour

header_remove('X-Powered-By'); header('X-Content-Type-Options: nosniff'); header('Cross-Origin-Resource-Policy: same-origin'); header('Referrer-Policy: no-referrer'); header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox");
$c = $_GET['c'] ?? ''; $f = $_GET['f'] ?? '';
if (!is_string($c) || preg_match('/^[0-9a-f]{6}$/', $c) !== 1 || !is_string($f) || !isset(THEME_FILES[$f])) { http_response_code(404); header('Content-Type: text/plain; charset=UTF-8'); exit('Not found'); }

/** A colour as lightness, strength and hue (OKLCH). Steps in these numbers look equally large to the eye, so a shade stays as readable as it was. */
function to_lch(int $r, int $g, int $b): array
{
    [$r, $g, $b] = array_map(static fn(int $v): float => ($v /= 255) <= .04045 ? $v / 12.92 : (($v + .055) / 1.055) ** 2.4, [$r, $g, $b]);
    $l = (.4122214708 * $r + .5363325363 * $g + .0514459929 * $b) ** (1 / 3); $m = (.2119034982 * $r + .6806995451 * $g + .1073969566 * $b) ** (1 / 3); $s = (.0883024619 * $r + .2817188376 * $g + .6299787005 * $b) ** (1 / 3);
    $x = 1.9779984951 * $l - 2.4285922050 * $m + .4505937099 * $s; $y = .0259040371 * $l + .7827717662 * $m - .8086757660 * $s;
    return [.2104542553 * $l + .7936177850 * $m - .0040720468 * $s, hypot($x, $y), fmod(rad2deg(atan2($y, $x)) + 360, 360)];
}
/** The same back as red, green and blue from 0 to 255. A colour that no screen can show is made a little weaker, never lighter or darker. */
function to_rgb(float $l, float $c, float $h): array
{
    for ($try = 0; ; $try++) {
        $x = $c * cos(deg2rad($h)); $y = $c * sin(deg2rad($h)); $p = ($l + .3963377774 * $x + .2158037573 * $y) ** 3; $m = ($l - .1055613458 * $x - .0638541728 * $y) ** 3; $s = ($l - .0894841775 * $x - 1.2914855480 * $y) ** 3;
        $v = [4.0767416621 * $p - 3.3077115913 * $m + .2309699292 * $s, -1.2684380046 * $p + 2.6097574011 * $m - .3413193965 * $s, -.0041960863 * $p - .7034186147 * $m + 1.7076147010 * $s];
        if ($try < 40 && $c > .001 && (min($v) < -.0005 || max($v) > 1.0005)) { $c *= .95; continue; }
        return array_map(static fn(float $n): int => (int) round(255 * (($n = max(0, min(1, $n))) <= .0031308 ? 12.92 * $n : 1.055 * $n ** (1 / 2.4) - .055)), $v);
    }
}
$own = array_map('hexdec', str_split($c, 2)); $base = array_map('hexdec', str_split(THEME_BASE, 2)); [$l1, $c1, $h1] = to_lch(...$own); [$l0, $c0] = to_lch(...$base);
$mid = max(.3, min($l1, $l0)); $full = $c1 / $c0; $soft = min($full, 1.2);
/** One shade of sea blue in the chosen colour. Anything that is not sea blue comes back unchanged. */
$shade = static function (int $r, int $g, int $b) use ($own, $base, $h1, $l0, $mid, $full, $soft): array {
    static $known = []; $key = "$r,$g,$b"; if (isset($known[$key])) { return $known[$key]; } if ([$r, $g, $b] === $base) { return $own; }
    [$l, $c, $h] = to_lch($r, $g, $b); if ($c < .002 || $h < 195 || $h > 268) { return $known[$key] = [$r, $g, $b]; }
    // Near the main colour the full strength is used; very light and very dark shades stay calm.
    $near = 1 - min(1, abs($l - $l0) / .32); $c *= $soft + ($full - $soft) * $near; $l = $l < $l0 ? $l * $mid / $l0 : $mid + ($l - $l0) * (1 - $mid) / (1 - $l0);
    return $known[$key] = to_rgb($l, $c, $h1);
};
$hex = static fn(array $v): string => vsprintf('%02x%02x%02x', $v);
$path = __DIR__ . '/' . THEME_FILES[$f]; $text = (string) file_get_contents($path);
$text = (string) preg_replace_callback('/(#|%23)([0-9a-f]{6})(?![0-9a-z_-])/i', static fn(array $m): string => $m[1] . $hex($shade(...array_map('hexdec', str_split($m[2], 2)))), $text);
$text = (string) preg_replace_callback('/(rgba?\(|-rgb:)(\d{1,3}), ?(\d{1,3}), ?(\d{1,3})/', static fn(array $m): string => $m[1] . implode(',', $shade((int) $m[2], (int) $m[3], (int) $m[4])), $text);
// The addresses inside a style sheet are counted from its own place, and this page stands elsewhere.
$text = (string) preg_replace_callback('~url\(\.\./images/([a-z0-9_-]+\.svg)\)~', static fn(array $m): string => isset(THEME_FILES[$m[1]]) ? 'url("theme.php?c=' . $c . '&f=' . $m[1] . '&v=' . (int) @filemtime(__DIR__ . '/' . THEME_FILES[$m[1]]) . '")' : 'url(assets/images/' . $m[1] . ')', $text);
$text = str_replace(['url(../images/', 'url(../vendor/'], ['url(assets/images/', 'url(assets/vendor/'], $text);
header('Content-Type: ' . (str_ends_with($f, '.css') ? 'text/css; charset=UTF-8' : 'image/svg+xml')); header('Cache-Control: public, max-age=31536000, immutable'); header('Content-Length: ' . strlen($text));
echo $text;

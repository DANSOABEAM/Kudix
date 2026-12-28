<?php
// Router for PHP's own test server: does what .htaccess does on Apache, so that u2/ to u5/ open the staff pages with a sign-in of their own.
declare(strict_types=1);
$path = (string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH); $root = dirname(__DIR__, 2);
if (preg_match('~^/(tenant|u([2-5]))/([a-z0-9_]+\.php)$~', $path, $m) !== 1 || !is_file("$root/tenant/$m[3]")) { return false; }
$_SERVER['KUDIX_SLOTS'] = '1'; if ($m[2] !== '') { $_SERVER['KUDIX_SLOT'] = $m[2]; } $_SERVER['SCRIPT_NAME'] = $_SERVER['PHP_SELF'] = "/tenant/$m[3]"; $_SERVER['SCRIPT_FILENAME'] = "$root/tenant/$m[3]"; chdir("$root/tenant"); require "$root/tenant/$m[3]";

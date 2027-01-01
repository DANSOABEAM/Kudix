<?php
// Helpers shared by the command-line tests. Not part of the application.
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$pass = 0; $fail = 0;
function check(string $label, bool $ok, string $detail = ''): void { global $pass, $fail; $ok ? $pass++ : $fail++; echo ($ok ? 'PASS  ' : 'FAIL  ') . $label . ($ok || $detail === '' ? '' : '  [' . mb_substr($detail, 0, 300) . ']') . PHP_EOL; }
function value(string $sql, array $p = []): mixed { global $db; $s = $db->prepare($sql); $s->execute($p); return $s->fetchColumn(); }
function run(string $sql, array $p = []): void { global $db; $db->prepare($sql)->execute($p); }
function add(string $t, array $r): int { global $db; run("INSERT INTO `$t` (`" . implode('`,`', array_keys($r)) . '`) VALUES (' . implode(',', array_fill(0, count($r), '?')) . ')', array_values($r)); return (int) $db->lastInsertId(); }
function remove_tree(string $d): void { foreach (scandir($d) as $f) { if ($f === '.' || $f === '..') { continue; } is_dir("$d/$f") ? remove_tree("$d/$f") : unlink("$d/$f"); } for ($i = 0; $i < 20 && !@rmdir($d); $i++) { usleep(50000); clearstatcache(); } }

/** A small browser: keeps cookies and sends the page's CSRF token. */
/** The platform team approves every change that institutions asked for, on its own page. Returns how many. */
function approve_changes(Browser $sa): int
{
    $n = 0; foreach ($GLOBALS['db']->query("SELECT id FROM institution_changes WHERE status = 'pending' ORDER BY id")->fetchAll(PDO::FETCH_COLUMN) as $id) { $sa->post('/super_admin/institution_changes.php', ['do' => 'approve', 'row' => (string) $id]); $n += value('SELECT status FROM institution_changes WHERE id = ?', [$id]) === 'approved' ? 1 : 0; } return $n;
}
final class Browser
{
    public int $status = 0; public string $body = ''; public string $head = ''; public string $place = ''; private CurlHandle $ch;
    public function __construct(private string $base) { $this->ch = curl_init(); curl_setopt_array($this->ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_COOKIEFILE => '', CURLOPT_TIMEOUT => 20]); }
    private function send(string $path, array $o): self
    {
        curl_setopt_array($this->ch, $o + [CURLOPT_URL => $this->base . $path]);
        $r = curl_exec($this->ch); if ($r === false) { throw new RuntimeException(curl_error($this->ch)); }
        $n = curl_getinfo($this->ch, CURLINFO_HEADER_SIZE); $this->head = substr($r, 0, $n); $this->body = substr($r, $n);
        $this->status = curl_getinfo($this->ch, CURLINFO_RESPONSE_CODE); $this->place = preg_match('/^Location: (.+?)\r?$/mi', $this->head, $m) ? $m[1] : '';
        return $this;
    }
    public function get(string $path, array $headers = []): self { return $this->send($path, [CURLOPT_HTTPGET => true, CURLOPT_HTTPHEADER => $headers]); }
    public function raw(string $path, array $data, array $headers = []): self { return $this->send($path, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => http_build_query($data), CURLOPT_HTTPHEADER => $headers]); }
    /** Sends a form that contains a file. */
    public function multipart(string $path, array $data): self { return $this->send($path, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $data, CURLOPT_HTTPHEADER => []]); }
    public function post(string $path, array $data, array $headers = []): self { $this->get($path); preg_match('/name="csrf" value="([a-f0-9]+)"/', $this->body, $m); return $this->raw($path, $data + ['csrf' => $m[1] ?? ''], $headers); }
    public function keep(string $name, string $value): self { curl_setopt($this->ch, CURLOPT_COOKIELIST, "Set-Cookie: $name=" . rawurlencode($value) . '; domain=127.0.0.1; path=/'); return $this; }
    public function cookie(): string { foreach (curl_getinfo($this->ch, CURLINFO_COOKIELIST) as $l) { return substr(strrchr($l, "\t"), 1); } return ''; }
    public function has(string $s): bool { return str_contains($this->isExcel() ? $this->sheet() : $this->body, $s); }
    /** Whether the answer is an Excel workbook that is offered as a download. */
    public function isExcel(): bool { return $this->status === 200 && str_contains($this->head, 'spreadsheetml.sheet') && str_contains(strtolower($this->head), 'attachment') && str_starts_with($this->body, "PK\x03\x04"); }
    /** The text of the workbook: one line for each row, with a bar between the cells. */
    public function sheet(bool $raw = false): string
    {
        $out = ''; $xml = $raw; for ($at = 0; substr($this->body, $at, 4) === "PK\x03\x04"; $at += 30 + $h['n'] + $h['x'] + $h['packed']) { $h = unpack('vmethod/vt/vd/Vcrc/Vpacked/Vsize/vn/vx', $this->body, $at + 8); $raw = substr($this->body, $at + 30 + $h['n'] + $h['x'], $h['packed']); if (str_contains(substr($this->body, $at + 30, $h['n']), 'worksheets/')) { $out .= $h['method'] === 8 ? (string) gzinflate($raw) : $raw; } }
        return $xml ? $out : html_entity_decode(strip_tags(str_replace(['</row>', '</c><c', '/><c'], ["\n", '</c> | <c', '/> | <c'], $out)), ENT_QUOTES | ENT_XML1);
    }
}

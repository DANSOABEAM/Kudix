/* Draws a QR code from the text in data-qr. It is made in the browser and sent to nobody. Byte mode, error correction M, versions 1 to 10 (up to 213 letters). */
(function (host) {
  'use strict';
  /* Version: [correction words per block, [[blocks, data words], ...], places of the small squares]. */
  const VERSIONS = [null, [10, [[1, 16]], []], [16, [[1, 28]], [6, 18]], [26, [[1, 44]], [6, 22]], [18, [[2, 32]], [6, 26]], [24, [[2, 43]], [6, 30]], [16, [[4, 27]], [6, 34]], [18, [[4, 31]], [6, 22, 38]], [22, [[2, 38], [2, 39]], [6, 24, 42]], [22, [[3, 36], [2, 37]], [6, 26, 46]], [26, [[4, 43], [1, 44]], [6, 28, 50]]];
  const EXP = [], LOG = []; for (let i = 0, x = 1; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if (x > 255) { x ^= 0x11d; } }
  const mul = (a, b) => a && b ? EXP[(LOG[a] + LOG[b]) % 255] : 0;
  function correction(data, n) {
    let g = [1]; for (let i = 0; i < n; i++) { const next = Array(g.length + 1).fill(0); g.forEach((v, k) => { next[k] ^= v; next[k + 1] ^= mul(v, EXP[i]); }); g = next; }
    const r = [...data, ...Array(n).fill(0)]; for (let i = 0; i < data.length; i++) { const f = r[i]; if (f) { g.forEach((v, k) => { r[i + k] ^= mul(v, f); }); } } return r.slice(data.length);
  }
  function words(bytes, v) {
    const [ec, groups] = VERSIONS[v], room = groups.reduce((s, [n, d]) => s + n * d, 0), bits = []; const put = (x, n) => { for (let i = n - 1; i >= 0; i--) { bits.push(x >> i & 1); } };
    put(4, 4); put(bytes.length, v < 10 ? 8 : 16); bytes.forEach(b => put(b, 8)); put(0, Math.min(4, room * 8 - bits.length)); while (bits.length % 8) { bits.push(0); }
    const data = []; for (let i = 0; i < bits.length; i += 8) { data.push(parseInt(bits.slice(i, i + 8).join(''), 2)); } for (let p = 236; data.length < room; p ^= 253) { data.push(p); }
    const blocks = []; let at = 0; groups.forEach(([n, d]) => { for (let i = 0; i < n; i++) { const part = data.slice(at, at += d); blocks.push([part, correction(part, ec)]); } });
    const out = [], most = Math.max(...blocks.map(b => b[0].length)); for (let i = 0; i < most; i++) { blocks.forEach(b => { if (i < b[0].length) { out.push(b[0][i]); } }); } for (let i = 0; i < ec; i++) { blocks.forEach(b => out.push(b[1][i])); } return out;
  }
  const MASKS = [(r, c) => (r + c) % 2, r => r % 2, (r, c) => c % 3, (r, c) => (r + c) % 3, (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2, (r, c) => r * c % 2 + r * c % 3, (r, c) => (r * c % 2 + r * c % 3) % 2, (r, c) => ((r + c) % 2 + r * c % 3) % 2];
  const rest = (value, poly, len) => { let x = value << len; const top = poly.toString(2).length; while (x.toString(2).length >= top && x) { x ^= poly << x.toString(2).length - top; } return value << len | x; };
  function matrix(text) {
    const bytes = [...new TextEncoder().encode(text)]; let v = 1; while (v < 11 && VERSIONS[v][1].reduce((s, [n, d]) => s + n * d, 0) * 8 < 4 + (v < 10 ? 8 : 16) + bytes.length * 8) { v++; } if (v > 10) { return null; }
    const size = 17 + 4 * v, fixed = Array.from({ length: size }, () => Array(size).fill(null)), set = (r, c, on) => { if (r >= 0 && c >= 0 && r < size && c < size) { fixed[r][c] = on ? 1 : 0; } };
    [[0, 0], [0, size - 7], [size - 7, 0]].forEach(([y, x]) => { for (let r = -1; r < 8; r++) { for (let c = -1; c < 8; c++) { const edge = Math.max(Math.abs(r - 3), Math.abs(c - 3)); set(y + r, x + c, edge !== 2 && edge !== 4); } } });
    const spots = VERSIONS[v][2]; spots.forEach(y => spots.forEach(x => { if (fixed[y][x] === null) { for (let r = -2; r < 3; r++) { for (let c = -2; c < 3; c++) { set(y + r, x + c, Math.max(Math.abs(r), Math.abs(c)) !== 1); } } } }));
    for (let i = 8; i < size - 8; i++) { if (fixed[6][i] === null) { set(6, i, i % 2 === 0); } if (fixed[i][6] === null) { set(i, 6, i % 2 === 0); } }
    const format = (grid, mask) => { const f = (rest(mask, 0x537, 10) ^ 0x5412) >>> 0, bit = i => f >> i & 1; for (let i = 0; i < 15; i++) { grid[i < 6 ? i : i < 8 ? i + 1 : size - 15 + i][8] = bit(i); grid[8][i < 8 ? size - 1 - i : i < 9 ? 7 : 14 - i] = bit(i); } grid[size - 8][8] = 1; };
    format(fixed, 0); if (v > 6) { const f = rest(v, 0x1f25, 12); for (let i = 0; i < 18; i++) { const r = Math.floor(i / 3), c = size - 11 + i % 3; fixed[r][c] = fixed[c][r] = f >> i & 1; } }
    const stream = words(bytes, v).flatMap(w => [7, 6, 5, 4, 3, 2, 1, 0].map(i => w >> i & 1)), free = []; let up = true;
    for (let c = size - 1; c > 0; c -= 2) { if (c === 6) { c--; } for (let k = 0; k < size; k++) { const r = up ? size - 1 - k : k; [c, c - 1].forEach(x => { if (fixed[r][x] === null) { free.push([r, x]); } }); } up = !up; }
    let best = null, least = Infinity;
    MASKS.forEach((hit, m) => {
      const g = fixed.map(r => [...r]); free.forEach(([r, c], i) => { g[r][c] = (stream[i] || 0) ^ (hit(r, c) === 0 ? 1 : 0); }); format(g, m);
      let cost = 0; const lines = [...g.map(r => r.join('')), ...g.map((_, c) => g.map(r => r[c]).join(''))]; lines.forEach(l => { (l.match(/0{5,}|1{5,}/g) || []).forEach(x => { cost += x.length - 2; }); for (let i = 0; i + 11 <= l.length; i++) { const x = l.substr(i, 11); if (x === '10111010000' || x === '00001011101') { cost += 40; } } });
      for (let r = 1; r < size; r++) { for (let c = 1; c < size; c++) { if (g[r][c] === g[r - 1][c] && g[r][c] === g[r][c - 1] && g[r][c] === g[r - 1][c - 1]) { cost += 3; } } }
      cost += Math.floor(Math.abs(g.flat().reduce((a, b) => a + b, 0) / (size * size) * 100 - 50) / 5) * 10; if (cost < least) { least = cost; best = g; }
    });
    return best;
  }
  if (typeof module !== 'undefined' && module.exports) { module.exports = matrix; return; }
  host.querySelectorAll('[data-qr]').forEach(box => {
    const m = matrix(box.dataset.qr); if (!m) { return; } const ns = 'http://www.w3.org/2000/svg', s = host.createElementNS(ns, 'svg'), p = host.createElementNS(ns, 'path'), n = m.length + 8;
    s.setAttribute('viewBox', `0 0 ${n} ${n}`); s.setAttribute('role', 'img'); s.setAttribute('aria-label', box.dataset.qrLabel || 'QR code'); s.setAttribute('shape-rendering', 'crispEdges');
    p.setAttribute('d', m.flatMap((r, y) => r.map((on, x) => on ? `M${x + 4} ${y + 4}h1v1h-1z` : '')).join('')); s.append(p); box.replaceChildren(s); box.hidden = false;
  });
})(typeof document === 'undefined' ? null : document);

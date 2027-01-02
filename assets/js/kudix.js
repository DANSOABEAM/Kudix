/* KUDIX shared behaviour: confirmation, loading states and menus. It never delays a click or a form. */
(function () {
  'use strict';
  const doc = document, root = doc.documentElement, content = doc.getElementById('content');
  let waitTimer = 0, resetTimer = 0, note = null;

  /* ---------- Loading states ---------- */
  function reset() {
    clearTimeout(waitTimer); clearTimeout(resetTimer);
    root.classList.remove('k-loading', 'k-waiting');
    doc.querySelectorAll('.is-busy').forEach(b => { b.classList.remove('is-busy'); b.removeAttribute('aria-busy'); });
    doc.querySelectorAll('form[data-busy]').forEach(f => { delete f.dataset.busy; delete f.dataset.ok; });
    const yes = doc.getElementById('confirmYes'); if (yes) { yes.disabled = false; }
    if (note) { note.hidden = true; }
  }
  function say(text) {
    if (!note) { note = doc.createElement('div'); note.className = 'k-working'; note.setAttribute('role', 'status'); doc.body.append(note); }
    note.textContent = text; note.hidden = false;
  }
  function loading(milliseconds) { root.classList.add('k-loading'); resetTimer = setTimeout(reset, milliseconds); }
  function skeleton() {
    if (!content || content.querySelector('.k-skeleton')) { return; }
    const s = doc.createElement('div'); s.className = 'k-skeleton'; s.setAttribute('aria-hidden', 'true'); s.append(doc.createElement('b'), doc.createElement('i'));
    [4, 7].forEach(rows => { const p = doc.createElement('div'); p.className = 'k-panel'; for (let n = 0; n < rows; n++) { p.append(doc.createElement('i')); } s.append(p); });
    content.append(s);
  }
  const isFile = text => /csv|excel|export|download/i.test(text);

  /* A form shows a spinner on the button that was used, and is sent only once. What was typed stays visible. */
  function busy(form, button) {
    form.dataset.busy = '1'; button = button || form.querySelector('button[type=submit],button:not([type])');
    const file = !!button && isFile(button.textContent);
    if (button) { button.classList.add('is-busy'); button.setAttribute('aria-busy', 'true'); }
    loading(file ? 2500 : 20000);
    if (!file) { waitTimer = setTimeout(() => say(form.method === 'post' ? 'Working. Please wait.' : 'Loading'), 900); }
  }
  /* ---------- Very large amounts ----------
     An amount above the limit of the institution is shown in figures and in words before it is saved, so that one zero too many is noticed. */
  const ONES = 'zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen'.split(' '), TENS = '- - twenty thirty forty fifty sixty seventy eighty ninety'.split(' ');
  function small(n) {
    const h = Math.floor(n / 100), r = n % 100, t = r < 20 ? ONES[r] : TENS[Math.floor(r / 10)] + (r % 10 ? '-' + ONES[r % 10] : '');
    return h ? ONES[h] + ' hundred' + (r ? ' and ' + t : '') : t;
  }
  function inWords(whole) {
    const parts = []; let left = whole.replace(/^0+(?=\d)/, '');
    ['', ' thousand', ' million', ' billion', ' trillion'].forEach(name => { const n = Number(left.slice(-3) || 0); left = left.slice(0, -3); if (n) { parts.unshift(small(n) + name); } });
    const last = Number(whole.slice(-3)); if (parts.length > 1 && last && last < 100) { const end = parts.pop(); return parts.join(', ') + ' and ' + end; }
    return parts.join(', ') || 'zero';
  }
  function largeOnes(f, button) {
    const top = content ? Number(content.dataset.warn || 0) : 0, found = []; if (!top || f.method !== 'post' || (button && /^(rejected|returned)$/.test(button.value))) { return found; }
    for (const b of f.elements) {
      if (b.tagName !== 'INPUT' || b.disabled || b.type === 'hidden' || b.inputMode !== 'decimal' || /limit|max|min_|rate|target|counted|percent|^n_/.test(b.name)) { continue; }
      const v = b.value.replace(/[, ]/g, ''); if (!/^\d{1,13}(\.\d+)?$/.test(v) || Number(v) <= top) { continue; }
      const [whole, part] = v.split('.'), label = b.getAttribute('aria-label') || (b.labels && b.labels[0] ? b.labels[0].textContent : 'Amount'), code = content.dataset.currency, cents = Number(((part || '') + '00').slice(0, 2));
      found.push([label.trim().replace(/\s*\((optional|[A-Z]{3}).*\)$/, '').replace(/ in [A-Z]{3}$/, ''), code + ' ' + whole.replace(/^0+(?=\d)/, '').replace(/\B(?=(\d{3})+$)/g, ',') + '.' + ((part || '') + '00').slice(0, 2),
        inWords(whole) + (code === 'GHS' ? ' Ghana cedis' : ' ' + code) + (cents ? ' and ' + small(cents) + (code === 'GHS' ? ' pesewas' : '/100') : '')]);
    }
    return found;
  }
  function showLarge(list) {
    const text = doc.getElementById('confirmText'), title = doc.getElementById('confirmTitle'); let box = doc.getElementById('confirmLarge');
    title.textContent = list.length ? 'Very large amount' : 'Please confirm'; title.classList.toggle('k-bad', list.length > 0);
    if (!list.length) { if (box) { box.remove(); } return; }
    if (!box) { box = doc.createElement('div'); box.id = 'confirmLarge'; box.className = 'k-large'; box.setAttribute('role', 'alert'); text.before(box); } box.replaceChildren();
    list.slice(0, 4).forEach(([name, sum, words]) => { const p = doc.createElement('p'), s = doc.createElement('strong'), w = doc.createElement('span'); p.append(name); s.textContent = sum; w.textContent = words.charAt(0).toUpperCase() + words.slice(1); p.append(s, w); box.append(p); });
    if (list.length > 4) { const p = doc.createElement('p'); p.textContent = 'and ' + (list.length - 4) + ' more'; box.append(p); }
  }
  function askFirst(f, large, button) {
    showLarge(large); doc.getElementById('confirmText').textContent = (large.length ? 'Count the zeros. Is ' + (large.length > 1 ? 'every amount' : 'this amount') + ' right? ' : '') + (f.dataset.confirm || '');
    // The button that was pressed can carry an answer, such as approve or refuse. It is sent along.
    f.querySelectorAll('input.k-pressed').forEach(x => x.remove()); if (button && button.name) { const x = doc.createElement('input'); x.type = 'hidden'; x.className = 'k-pressed'; x.name = button.name; x.value = button.value; f.append(x); }
    const yes = doc.getElementById('confirmYes'); yes.textContent = large.length ? 'Yes, it is right' : f.dataset.confirmLabel || 'Continue';
    yes.onclick = () => { f.dataset.ok = '1'; yes.disabled = true; busy(f, yes); f.submit(); };
    bootstrap.Modal.getOrCreateInstance('#confirmBox').show();
  }
  doc.addEventListener('submit', ev => {
    const f = ev.target; if (ev.defaultPrevented) { return; }
    const large = f.dataset.ok ? [] : largeOnes(f, ev.submitter);
    if ((f.dataset.confirm || large.length) && !f.dataset.ok) { ev.preventDefault(); askFirst(f, large, ev.submitter); return; }
    if (f.target === '_blank') { return; }
    if (f.dataset.busy) { ev.preventDefault(); return; }
    busy(f, ev.submitter);
  });

  /* A link that takes a moment shows the outline of a page. */
  doc.addEventListener('click', ev => {
    const a = ev.target.closest('a[href]');
    if (!a || ev.defaultPrevented || ev.button || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey || a.target || a.hasAttribute('download')) { return; }
    const to = new URL(a.href, location.href);
    if (to.origin !== location.origin || !to.pathname.endsWith('.php') || to.pathname.endsWith('/download.php') || isFile(to.search) || (to.hash && to.pathname === location.pathname && to.search === location.search)) { return; }
    clearTimeout(waitTimer); clearTimeout(resetTimer); loading(15000);
    waitTimer = setTimeout(() => { skeleton(); root.classList.add('k-waiting'); say('Loading'); }, 450);
  });
  addEventListener('pageshow', ev => { if (ev.persisted) { reset(); } });

  /* ---------- One window, one account ----------
     When another person signed in at the same address, a window that was left open says so instead of quietly showing the other account. */
  try {
    const key = 'kudixWho' + location.pathname.replace(/[^/]*$/, '');
    if (!content || !content.dataset.who) { sessionStorage.removeItem(key); }
    else {
      const was = sessionStorage.getItem(key); sessionStorage.setItem(key, content.dataset.who);
      if (was && was !== content.dataset.who) {
        const box = doc.createElement('div'), text = doc.createElement('span'); box.className = 'alert alert-warning k-noprint'; box.setAttribute('role', 'alert');
        text.textContent = 'This window now belongs to ' + content.dataset.name + '. The account that was open here before is signed out, and nothing was done with it. To work with two accounts, choose Open another account under your name.'; box.append(text);
        const title = content.querySelector('.k-title'); if (title) { title.after(box); } else { content.prepend(box); }
      }
    }
  } catch (e) { /* private window */ }

  /* ---------- What an action did ---------- */
  /* A mark pops up instead of a line in the page. Success goes away by itself; a refusal, a warning or a long message stays until it is closed. Without scripts the line stays in the page. */
  const said = [...doc.querySelectorAll('.k-app .k-said')];
  if (said.length) {
    const nav = performance.getEntriesByType('navigation')[0], again = nav && nav.type !== 'navigate', rank = ['success', 'info', 'warning', 'danger'], tell = [];
    said.forEach(x => { if (!(again && 'once' in x.dataset)) { tell.push([x.dataset.said, x.textContent.trim()]); } x.remove(); });
    if (tell.length) {
      const kind = rank[Math.max(...tell.map(x => rank.indexOf(x[0])))] || 'info', long = tell.reduce((n, x) => n + x[1].length, 0), stay = kind !== 'success' || long > 130, make = (tag, cls, text) => { const x = doc.createElement(tag); x.className = cls; if (text) { x.textContent = text; } return x; };
      const box = make(stay ? 'dialog' : 'div', 'k-mark k-noprint is-' + kind), pic = make('span', 'k-mark-pic'); pic.setAttribute('aria-hidden', 'true');
      pic.innerHTML = '<svg viewBox="0 0 52 52"><circle cx="26" cy="26" r="23"/><path d="' + ({ success: 'M15 27l8 8 15-17', danger: 'M18 18l16 16M34 18L18 34' }[kind] || 'M26 14v15M26 36.5v.5') + '"/></svg>';
      box.append(pic); if (!stay) { box.setAttribute('role', 'status'); } doc.body.append(box); tell.forEach(x => box.append(make('p', '', x[1])));
      const close = () => { box.classList.add('is-off'); setTimeout(() => box.remove(), 220); };
      if (stay) {
        const back = doc.activeElement, ok = make('button', 'btn btn-primary', 'OK'); ok.type = 'button'; box.append(ok); box.setAttribute('aria-label', kind === 'success' ? 'Done' : 'Please read');
        ok.addEventListener('click', () => box.close()); box.addEventListener('click', ev => { if (ev.target === box) { box.close(); } }); box.addEventListener('close', () => { box.remove(); if (back && back !== doc.body) { back.focus({ preventScroll: true }); } }); box.showModal(); ok.focus();
      } else { let t = setTimeout(close, Math.min(6000, 1500 + long * 40)); box.addEventListener('click', () => { clearTimeout(t); close(); }); }
    }
  }

  /* ---------- Light or dark ----------
     The choice is kept in this browser for a year, for every page of KUDIX. */
  const theme = doc.getElementById('theme');
  if (theme) {
    theme.addEventListener('click', () => {
      const dark = root.dataset.theme !== 'dark'; if (dark) { root.dataset.theme = 'dark'; } else { delete root.dataset.theme; }
      theme.setAttribute('aria-pressed', String(dark));
      doc.cookie = 'kudix_theme=' + (dark ? 'dark' : 'light') + '; path=' + new URL('..', location.href).pathname + '; max-age=31536000; samesite=lax' + (location.protocol === 'https:' ? '; secure' : '');
      doc.dispatchEvent(new Event('kudix:theme'));
    });
  }

  /* ---------- Menus ---------- */
  doc.addEventListener('shown.bs.dropdown', ev => {
    const m = ev.target.parentElement.querySelector('.dropdown-menu');
    if (m && m.closest('.k-nav') && innerWidth >= 992 && m.getBoundingClientRect().right > root.clientWidth - 8) { m.classList.add('dropdown-menu-end'); }
  });
  /* Pointing at a menu opens it, and leaving it closes it. The click that follows leaves it open. The keyboard and a finger open menus by pressing, as before. */
  let pointed = null, turn = 0;
  const menus = [...doc.querySelectorAll('.k-nav .dropdown, .k-tools .dropdown')].map(box => [box, box.querySelector('.dropdown-toggle')]), fold = t => { if (t.classList.contains('show')) { bootstrap.Dropdown.getOrCreateInstance(t).hide(); } if (pointed === t) { pointed = null; } };
  const unfold = t => {
    if (t.classList.contains('show')) { return; } menus.forEach(([, x]) => { if (x !== t) { fold(x); } });
    /* Bootstrap puts the keyboard on the button it opens. By mouse the keyboard stays where the person is typing. */
    t.focus = () => {}; try { bootstrap.Dropdown.getOrCreateInstance(t).show(); } finally { delete t.focus; } pointed = t;
  };
  menus.forEach(([box, t]) => {
    const wide = () => innerWidth >= 992 || !box.closest('.k-nav');
    box.addEventListener('pointerenter', ev => { if (ev.pointerType !== 'mouse' || !wide()) { return; } clearTimeout(turn); turn = setTimeout(() => unfold(t), 90); });
    box.addEventListener('pointerleave', ev => { if (ev.pointerType !== 'mouse' || !wide()) { return; } clearTimeout(turn); turn = setTimeout(() => fold(t), 240); });
  });
  window.addEventListener('click', ev => { const t = ev.target.closest && ev.target.closest('.dropdown-toggle'); if (t && t === pointed && t.classList.contains('show')) { ev.preventDefault(); ev.stopImmediatePropagation(); pointed = null; } }, true);
  doc.addEventListener('keydown', ev => { if (ev.key === 'Escape' && pointed) { fold(pointed); } });
  const drawer = doc.getElementById('menu');
  if (drawer) { drawer.addEventListener('shown.bs.offcanvas', () => { const g = drawer.querySelector('.dropdown-toggle.active'); if (g) { bootstrap.Dropdown.getOrCreateInstance(g).show(); } }); }

  /* ---------- Search in the top bar ---------- */
  const make = (tag, name, text) => { const e = doc.createElement(tag); if (name) { e.className = name; } if (text) { e.textContent = text; } return e; };
  const plain = text => text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
  const seek = doc.getElementById('seek'), list = doc.getElementById('seekList');
  if (seek && list) {
    let turn = 0, wait = 0;
    const close = () => { turn++; clearTimeout(wait); list.hidden = true; };
    const links = () => [...list.querySelectorAll('a')];
    /* Pages of the menu are found here; records are found by the server, which checks what the person may see. */
    const pages = text => {
      const seen = new Set(), found = [...doc.querySelectorAll('.k-nav a')].filter(a => plain(a.textContent).includes(plain(text)) && !seen.has(a.href) && seen.add(a.href)).slice(0, 4);
      if (!found.length) { return null; }
      const s = make('section'), u = make('ul'); s.append(make('h2', '', 'Pages'), u);
      found.forEach(a => { const li = make('li'), to = make('a', '', a.textContent.trim()); to.href = a.href; li.append(to); u.append(li); }); return s;
    };
    const look = async () => {
      const text = seek.value.trim(), mine = ++turn; if (text.length < 2) { list.hidden = true; return; }
      try {
        const r = await fetch('search.php?part=1&q=' + encodeURIComponent(text), { credentials: 'same-origin', cache: 'no-store', redirect: 'error' });
        if (!r.ok) { throw new Error(); }
        const html = await r.text(); if (mine !== turn) { return; }
        list.innerHTML = html; const p = pages(text); if (p) { const none = list.querySelector('.k-empty'); if (none) { none.remove(); } list.prepend(p); } list.hidden = false;
      } catch (e) { if (mine === turn) { list.replaceChildren(make('p', 'k-empty', 'Search did not answer. Press Enter to try again.')); list.hidden = false; } }
    };
    seek.addEventListener('input', () => { clearTimeout(wait); if (seek.value.trim().length < 2) { close(); } else { wait = setTimeout(look, 220); } });
    seek.addEventListener('focus', () => { if (list.childElementCount && seek.value.trim().length > 1) { list.hidden = false; } });
    seek.form.addEventListener('keydown', ev => {
      if (ev.key === 'Escape') { close(); seek.focus(); list.hidden = true; return; }
      if (ev.key !== 'ArrowDown' && ev.key !== 'ArrowUp') { return; }
      const all = links(); if (list.hidden || !all.length) { return; }
      ev.preventDefault(); const at = all.indexOf(doc.activeElement) + (ev.key === 'ArrowDown' ? 1 : -1);
      if (at < 0) { seek.focus(); } else { all[Math.min(at, all.length - 1)].focus(); }
    });
    seek.form.addEventListener('submit', ev => { if (seek.value.trim() === '') { ev.preventDefault(); } }, true);
    doc.addEventListener('pointerdown', ev => { if (!seek.form.contains(ev.target)) { list.hidden = true; } });
    seek.form.addEventListener('focusout', ev => { if (ev.relatedTarget && !seek.form.contains(ev.relatedTarget)) { list.hidden = true; } });
    doc.addEventListener('keydown', ev => { if (ev.key === '/' && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !ev.target.closest('input,textarea,select,[contenteditable]') && seek.offsetParent) { ev.preventDefault(); seek.focus(); seek.select(); } });
  }

  /* ---------- An area brings its officer and branch ---------- */
  doc.querySelectorAll('[data-areas]').forEach(box => {
    const map = JSON.parse(box.dataset.areas), area = box.querySelector('[name=area_id]'), who = box.querySelector('[name=officer]'), branch = box.closest('form').querySelector('select[name=branch_id]');
    const set = (list, v) => { if ([...list.options].some(o => o.value === String(v))) { list.value = String(v); } };
    area.addEventListener('change', () => { const a = map[area.value]; if (!a) { return; } set(who, a[0] || ''); if (branch) { set(branch, a[1]); } });
    who.addEventListener('change', () => { if (area.value !== '' || who.value === '') { return; } const k = Object.keys(map).find(x => String(map[x][0]) === who.value); if (k) { set(area, k); if (branch) { set(branch, map[k][1]); } } });
  });

  /* ---------- Loan application: dates, instalments and the guaranteed fund follow each other. The server checks everything again. ---------- */
  doc.querySelectorAll('form[data-loan]').forEach(form => {
    const rules = JSON.parse(form.dataset.loan), f = n => form.elements[n], sum = form.querySelector('[data-loan-sum]'), save = form.querySelector('[data-loan-save]'), fund = form.querySelector('[data-gf-line]'), show = n => n.toLocaleString('en-GB', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
    const day = s => { const d = new Date(s + 'T00:00:00Z'); return isNaN(d) ? null : d; }, text = d => d.toISOString().slice(0, 10);
    const add = (d, often, n) => {
      // Daily repayments leave out Saturdays and Sundays; a start on one of them becomes the Monday after it.
      const x = new Date(d), gap = { day: 1, weekly: 7, biweekly: 14 }[often]; if (gap) { x.setUTCDate(x.getUTCDate() + gap * n); return x; }
      if (often === 'daily') { const off = { 6: 2, 0: 1 }[x.getUTCDay()] ?? 0; x.setUTCDate(x.getUTCDate() + off); const rest = n % 5; x.setUTCDate(x.getUTCDate() + Math.floor(n / 5) * 7 + rest + (x.getUTCDay() + rest > 5 ? 2 : 0)); return x; }
      const at = x.getUTCDate(); x.setUTCDate(1); x.setUTCMonth(x.getUTCMonth() + n * (often === 'quarterly' ? 3 : 1)); x.setUTCDate(Math.min(at, new Date(Date.UTC(x.getUTCFullYear(), x.getUTCMonth() + 1, 0)).getUTCDate())); return x;
    };
    // A start date typed by hand stays. Otherwise it follows the date of application.
    let own = f('first_repayment_on').value > form.dataset.today, chosen = false, wish = '';
    const rule = () => rules[f('product_id').value], often = () => f('repayment_frequency').value, paid = () => Math.max(1, (+f('term').value || 0) - rule().quiet);
    // The first repayment comes after the days of grace of the product or, without them, one instalment period later. Never before tomorrow.
    const first = () => {
      const r = rule(); if (own || !r) { return; } const once = often() === 'bullet', n = (once ? (terms() || 1) : r.quiet) + (r.wait === null && !once ? 1 : 0);
      const from = d => add(r.wait === null ? d : add(d, 'day', r.wait), often(), n), today = day(form.dataset.today); let to = from(day(f('applied_on').value) || today); if (to <= today) { to = from(today); } f('first_repayment_on').value = text(to);
    };
    // Months and instalments follow each other: 3 months are 13 weekly instalments.
    const YEAR = { daily: 260, weekly: 52, biweekly: 26, monthly: 12, quarterly: 4 }, count = (way, m) => Math.max(1, Math.round(way === 'bullet' ? m : m * YEAR[way] / 12));
    const whole = (way, n) => { if (way === 'bullet') { return n; } const m = Math.max(1, Math.round(n * 12 / YEAR[way])); return count(way, m) === n ? m : null; };
    const lasts = (way, n) => whole(way, n) ?? Math.round(n * 120 / YEAR[way]) / 10;
    // A loan repaid once has one instalment, however many months it lasts. Its length is then in the months alone.
    const terms = () => often() === 'bullet' ? Math.round(+f('months').value || 0) : +f('term').value || 0;
    const months = () => { const n = terms(); f('months').value = n > 0 ? lasts(often(), n) : ''; };
    const term = () => { const m = +f('months').value; if (often() === 'bullet') { f('term').value = 1; } else if (m > 0) { f('term').value = count(often(), m); } };
    const RHYTHM = { monthly: 'Paid every month: 1 payment for each month', weekly: 'Paid every week: about 4 payments for each month', biweekly: 'Paid every two weeks: about 2 payments for each month', daily: 'Paid Monday to Friday: about 22 payments for each month', quarterly: 'Paid every three months: 1 payment for 3 months', bullet: 'Paid once, at the end of the months' };
    const end = () => { let a = day(f('first_repayment_on').value); if (a && often() === 'daily') { a = add(a, 'daily', 0); f('first_repayment_on').value = text(a); } if (a && terms() > 0) { f('last_repayment_on').value = text(often() === 'bullet' ? a : add(a, often(), paid() - 1)); } };
    const charge = (r, n) => (r.fees || []).reduce((all, x) => { let v = x.fixed ?? n * x.rate / 100; v = Math.max(v, x.min || 0); if (x.max !== null) { v = Math.min(v, x.max); } return all + Math.round(v * 100) / 100; }, 0);
    const feeLine = (r, n, money) => {
      if (form.dataset.fee === undefined) { return; } const fee = charge(r, n), lack = fee - +form.dataset.fee; if (lack > 0.004) { save.disabled = true; }
      if (fee > 0) { sum.append(make('p', lack > 0.004 ? 'k-bad' : 'k-good', 'The processing and application fee is ' + money + ' ' + show(fee) + '. ' + (lack > 0.004 ? 'It is short by ' + money + ' ' + show(lack) + '. Take it on Deposit first.' : 'It is paid.'))); }
    };
    // The interest, worked out the same way as on the server. Returns [interest in all, highest instalment].
    const cents = x => Math.round(x * 100 + 1e-7) / 100, percent = () => { const x = f('interest_rate').value.trim().replace(/%$/, '').trim(); return /^\d{1,3}(\.\d{1,6})?$/.test(x) && +x <= 100 ? +x : null; };
    const interest = (r, n, rate, term) => {
      const way = often(), year = { month: 12, year: 1, week: 52 }[r.period] ?? r.days, i = rate * year / 100 / ({ monthly: 12, bullet: 12, quarterly: 4, weekly: 52, biweekly: 26, daily: 260 }[way]), count = way === 'bullet' ? 1 : term - r.quiet;
      if (count < 1) { return null; } if (way === 'bullet' || r.method === 'flat') { const m = r.period === 'month' || r.period === 'year' ? lasts(way, term) : null, all = cents(way === 'bullet' || m === null ? n * i * term : n * rate * m / (r.period === 'month' ? 100 : 1200)); return [all, all / count + n / (way === 'bullet' ? 1 : Math.max(1, count - r.skip))]; }
      const skip = Math.min(r.skip, count - 1), rest = count - skip, grow = Math.pow(1 + i, rest), pay = r.method === 'reducing_equal_instalment' && i > 0 ? cents(n * i * grow / (grow - 1)) : 0, even = cents(n / rest); let left = n, all = 0, most = 0;
      for (let k = 0; k < count; k++) { const w = cents(left * i) * (k === 0 ? r.quiet + 1 : 1), p = k < skip ? 0 : Math.min(left, k === count - 1 ? left : (pay ? pay - cents(left * i) : even)); all += w; most = Math.max(most, p + w); left = cents(left - p); }
      return [all, most];
    };
    const interestLine = (r, amounts, money) => {
      const rate = percent(), term = terms(), each = { monthly: 'every month', weekly: 'every week', biweekly: 'every two weeks', daily: 'every day, Monday to Friday', quarterly: 'every three months' }[often()]; if (rate === null) { sum.append(make('p', 'k-bad', 'Enter the interest rate, percent ' + r.word + ', to see the interest.')); return; }
      if (!(term > 0)) { sum.append(make('p', '', 'Enter the number of months to see the interest.')); return; } const span = r.often[often()], m = lasts(often(), term); if (span && (term < span[0] || term > span[1])) { sum.append(make('p', 'k-bad', 'This product allows ' + span[0] + ' to ' + span[1] + (often() === 'bullet' ? ' months.' : ' instalments when repaid ' + (each || '') + '.'))); } const all = amounts.map(n => interest(r, n, rate, term)); if (all.includes(null)) { return; }
      const gain = all.reduce((s, x) => s + x[0], 0), lent = amounts.reduce((s, n) => s + n, 0), line = make('p'); line.append('Interest at ' + rate + '% ' + r.word + ' for ' + m + (m === 1 ? ' month: ' : ' months: '), make('strong', '', money + ' ' + show(gain)), '. To pay back in all: ', make('strong', '', money + ' ' + show(lent + gain)), each && term > 1 ? ', in ' + (term - r.quiet) + ' instalments of about ' + show(all.reduce((s, x) => s + x[1], 0)) + ' ' + each + '.' : '.'); sum.append(line); if (wish) { sum.append(make('p', 'k-bad', wish)); }
    };
    // A product with its own rate shows it. Without one, the rate is typed here.
    let typed = null; const rateBox = f('interest_rate'), rateHelp = doc.getElementById(rateBox.id + '_help');
    const rateOf = r => {
      if (typed === null) { typed = r.rate === null ? rateBox.value : ''; } const fixed = r.rate !== null; rateBox.readOnly = fixed; rateBox.required = !fixed; rateBox.value = fixed ? r.rate : typed;
      rateHelp.textContent = 'Percent ' + r.word + ', ' + (r.method === 'flat' ? 'flat' : 'reducing balance') + (fixed ? '. Set by the product' : '. You enter it for this loan');
    };
    // What the customer can pay each time gives the smallest number of instalments that covers the loan and its interest.
    const fit = () => {
      const box = f('pay_each'); wish = ''; if (!box) { return; } box.disabled = often() === 'bullet'; const r = rule(), can = parseFloat(box.value.replace(/[, ]/g, '')) || 0, n = parseFloat(f('amount').value.replace(/[, ]/g, '')) || 0, rate = percent(), span = r && r.often[often()]; if (box.disabled || !(can > 0) || !(n > 0) || rate === null || !span) { return; }
      let least = null; for (let k = span[0]; k <= span[1]; k++) { const x = interest(r, n, rate, k); if (x === null) { continue; } if (x[1] <= can + 0.02) { f('term').value = k; months(); first(); end(); return; } least = least === null ? x[1] : Math.min(least, x[1]); }
      if (least !== null) { wish = 'With ' + form.dataset.money + ' ' + show(can) + ' each time this loan cannot be paid back within ' + span[1] + ' instalments. The least is ' + form.dataset.money + ' ' + show(least) + ' each time.'; }
    };
    const free = () => { if (f('pay_each')) { f('pay_each').value = ''; } wish = ''; };
    rateBox.addEventListener('input', () => { typed = rateBox.value; fit(); gf(); });
    // A group: every member has an own amount and an own guaranteed fund.
    const team = () => {
      const r = rule(), money = form.dataset.money, amounts = []; if (!r) { return; } let all = 0, count = 0, bad = 0; sum.replaceChildren();
      form.querySelectorAll('[data-member]').forEach(row => {
        const n = parseFloat(row.querySelector('input').value.replace(/[, ]/g, '')) || 0, out = row.querySelector('[data-check]'); out.replaceChildren(); if (n <= 0) { return; } all += n; count++; amounts.push(n);
        const need = Math.ceil(Math.round(n * (r.gf || 0) * 1e4) / 1e6 * 100 - 1e-6) / 100, short = need - +row.dataset.free;
        const wrong = r.gf === null ? 'No guaranteed fund percentage is set' : (short > 0.004 ? 'Needs ' + show(need) + ', short by ' + show(short) : ''); if (wrong) { bad++; } out.append(make('small', wrong ? 'k-bad' : 'k-good', wrong || 'Needs ' + show(need) + ', enough'));
      });
      save.disabled = bad > 0 || !count; if (!count) { return; } sum.append(make('p', '', count + (count === 1 ? ' member, together ' : ' members, together ') + money + ' ' + show(all) + '.')); if (bad) { sum.append(make('p', 'k-bad', bad + (bad === 1 ? ' member does' : ' members do') + ' not pass the check.')); } interestLine(r, amounts, money); feeLine(r, all, money);
    };
    const gf = () => {
      if (form.hasAttribute('data-team')) { team(); return; }
      const r = rule(), n = parseFloat(f('amount').value.replace(/,/g, '')) || 0; if (!r) { return; } sum.replaceChildren(); save.disabled = false; fund.classList.remove('k-good', 'k-bad'); if (!n) { return; }
      if (r.gf === null) { sum.append(make('p', 'k-bad', 'The General Manager has not set the guaranteed fund of this product yet.')); return; }
      const need = Math.ceil(Math.round(n * r.gf * 1e4) / 1e6 * 100 - 1e-6) / 100, short = need - +form.dataset.gf, money = form.dataset.money;
      const low = short > 0.004; save.disabled = low; fund.classList.add(low ? 'k-bad' : 'k-good');
      sum.append(make('p', low ? 'k-bad' : 'k-good', (low ? 'Not allowed. ' : 'Allowed. ') + 'This loan needs ' + money + ' ' + show(need) + ' in the guaranteed fund (' + r.gf + '%). ' + (low ? 'It is short by ' + money + ' ' + show(short) + '. Take a guaranteed fund deposit first.' : 'The customer has enough.')));
      interestLine(r, [n], money); feeLine(r, n, money); // The processing and application fee is paid before the loan is applied for.
    };
    const termHelp = doc.getElementById(f('term').id + '_help');
    const product = now => {
      const r = rule(); if (!r) { return; } rateOf(r); [...f('repayment_frequency').options].forEach(o => { o.hidden = o.disabled = !r.often[o.value]; });
      if (!r.often[often()]) { f('repayment_frequency').value = r.usual; } const span = r.often[often()]; const once = often() === 'bullet'; if (span) { f('term').min = once ? 1 : span[0]; f('term').max = span[1]; } f('term').disabled = once; termHelp.textContent = RHYTHM[often()]; f('last_repayment_on').disabled = often() === 'bullet';
      // On a form that was filled in before, the months follow the instalments. Otherwise the instalments follow the months.
      if (now === 'open' && +f('term').value > 0) { if (once) { term(); } else { months(); } chosen = true; } else {
        if (!chosen && r.months !== null) { f('months').value = r.months; } term(); const n = terms(); if (chosen && span && r.months !== null && (n < span[0] || n > span[1])) { f('months').value = r.months; chosen = false; term(); } months();
      }
      first(); fit(); end(); gf();
    };
    f('product_id').addEventListener('change', () => { f('repayment_frequency').value = rule().usual; product(); }); f('repayment_frequency').addEventListener('change', product); f('amount')?.addEventListener('input', () => { fit(); gf(); }); form.querySelectorAll('[data-member] input').forEach(i => i.addEventListener('input', team));
    f('applied_on').addEventListener('change', () => { own = false; first(); end(); gf(); }); f('pay_each')?.addEventListener('input', () => { fit(); gf(); });
    f('months').addEventListener('change', () => { months(); gf(); });
    f('months').addEventListener('input', () => { chosen = f('months').value !== ''; free(); term(); if (often() === 'bullet') { first(); } end(); gf(); });
    f('term').addEventListener('input', () => { chosen = true; free(); months(); if (often() === 'bullet') { first(); } end(); gf(); }); f('first_repayment_on').addEventListener('change', () => { own = f('first_repayment_on').value !== ''; first(); end(); });
    f('last_repayment_on').addEventListener('change', () => { const a = day(f('first_repayment_on').value), z = day(f('last_repayment_on').value); if (!a || !z || z < a) { end(); return; } let n = 1; while (n < 800 && add(a, often(), n) <= z) { n++; } f('term').value = n + rule().quiet; chosen = true; free(); months(); end(); gf(); });
    product('open');
  });

  /* ---------- Search inside a list ---------- */
  doc.querySelectorAll('[data-find]').forEach(box => {
    const pick = box.dataset.findItems || 'tbody tr', items = () => box.querySelectorAll(pick); if (items().length < 4) { return; }
    const row = make('div', 'k-seek k-seek-here k-noprint'), icon = make('i', 'fa-solid fa-magnifying-glass'), field = make('input'), none = make('p', 'k-empty', 'Nothing matches.');
    icon.setAttribute('aria-hidden', 'true'); field.type = 'search'; field.placeholder = box.dataset.find; field.setAttribute('aria-label', box.dataset.find); none.hidden = true; none.setAttribute('role', 'status'); row.append(icon, field);
    const head = box.querySelector(':scope > .k-panel-head'), first = box.querySelector(pick).closest('.table-responsive') || box.querySelector(pick).closest('table') || box.querySelector(pick);
    if (box.dataset.findItems) { box.prepend(row, none); } else if (head) { head.insertAdjacentElement('afterend', row); row.after(none); } else { first.before(row, none); }
    const sift = () => {
      const words = plain(field.value).split(/\s+/).filter(Boolean); let left = 0;
      items().forEach(r => { const text = plain(r.textContent), on = words.every(w => text.includes(w)); r.hidden = !on; left += on ? 1 : 0; }); none.hidden = left > 0;
    };
    field.addEventListener('input', sift); field.addEventListener('keydown', ev => { if (ev.key === 'Enter') { ev.preventDefault(); } }); doc.addEventListener('kudix:live', () => { if (field.value) { sift(); } });
  });

  /* ---------- Movement ----------
     Only for the eye: the page is complete without it, nothing waits for it, and it is left out when the person prefers less movement. */
  if (content && 'IntersectionObserver' in window && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
    const later = [...content.querySelectorAll('.k-panel,.k-tile,.k-figures>div')].filter(x => !x.parentElement.closest('.k-panel') && x.getBoundingClientRect().top > innerHeight);
    const seen = new IntersectionObserver(all => all.forEach(x => { if (x.isIntersecting) { x.target.classList.add('is-seen'); seen.unobserve(x.target); setTimeout(() => x.target.classList.remove('k-later', 'is-seen'), 700); } }), { rootMargin: '0px 0px -5% 0px' });
    later.forEach(x => { x.classList.add('k-later'); seen.observe(x); });
    /* Figures count up quickly to the value the server sent. */
    const figures = [...content.querySelectorAll('.k-figures dd:not(.k-fig-note):not(.k-fig-icon)')].filter(x => x.getBoundingClientRect().top < innerHeight).map(x => { const m = x.textContent.match(/^(\D*?)([\d,]+)(\.\d+)?(\D*)$/); return m && +m[2].replace(/,/g, '') > 9 ? { x, end: x.textContent, m, to: +m[2].replace(/,/g, '') } : null; }).filter(Boolean);
    const begin = performance.now(), step = now => {
      const part = Math.min(1, (now - begin) / 520), ease = 1 - (1 - part) ** 3;
      figures.forEach(f => { if (!f.x.isConnected) { return; } f.x.textContent = part === 1 ? f.end : f.m[1] + Math.round(f.to * ease).toLocaleString('en-GB') + (f.m[3] || '') + f.m[4]; });
      if (part < 1) { requestAnimationFrame(step); }
    };
    if (figures.length && !doc.hidden) { requestAnimationFrame(step); }
  }

  /* ---------- A page left alone ----------
     Work on a page counts as being present, so a long form is not lost. After the quiet time of the institution the page is emptied, so that nobody
     passing by can read customer records. One minute before, a line offers to stay. Tabs of one browser tell each other. */
  /* The moving sky rests on a computer that cannot draw it smoothly, so that typing and signing in stay quick. */
  function skyPace() {
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) { return; }
    setTimeout(() => { let n = 0; const t = performance.now(), f = now => { n++; if (now - t < 1200) { requestAnimationFrame(f); } else if (!doc.hidden && n / (now - t) * 1000 < 25) { doc.body.classList.add('k-calm'); } }; if (!doc.hidden) { requestAnimationFrame(f); } }, 900);
  }
  if (doc.querySelector('.k-away-sky,.k-plate')) { skyPace(); }
  function closePage() {
    if (doc.body.classList.contains('k-stop')) { return; } const m = make('main', 'k-glass'), a = make('a', 'btn btn-primary', 'Sign in'), sky = make('div', 'k-away-sky'), mark = make('div', 'k-away-mark'), plate = make('span', 'k-logo');
    const logo = doc.querySelector('.k-head .k-logo img'), org = doc.querySelector('.k-org-name'), platform = doc.body.classList.contains('is-platform'), pic = make('img'); a.href = 'login.php';
    /* Only the logo and the name of the institution stay. Everything that moves is for the eye alone. */
    pic.src = logo ? logo.src : '../assets/images/logo.png'; pic.width = 880; pic.height = 323; pic.alt = 'KUDIX Micro Banking'; plate.append(pic); mark.append(plate);
    sky.setAttribute('aria-hidden', 'true'); for (let i = 0; i < 4; i++) { sky.append(make('span', 'k-away-glow')); }
    for (let i = 0; i < 14; i++) { sky.append(make('span', 'k-away-spark')); }
    m.append(mark); if (org) { m.append(make('p', 'k-away-org', org.textContent)); }
    m.append(make('h1', '', 'You are signed out'), make('p', '', 'KUDIX closed this page to protect the records on it. Nothing that was sent before is lost.'), a);
    try { sessionStorage.removeItem('kudixChat'); } catch (e) { /* private window */ }
    doc.title = 'Signed out | KUDIX Micro Banking'; doc.body.className = 'k-stop k-away' + (platform ? ' is-platform' : ''); doc.body.replaceChildren(sky, m); scrollTo(0, 0); a.focus(); skyPace();
  }
  if (content && content.dataset.idle) {
    const quiet = +content.dataset.idle * 1000, warn = Math.min(60000, quiet / 3), STORE = 'kudixSeen' + location.pathname.replace(/[^/]*$/, '');
    let seen = Date.now() - quiet + content.dataset.left * 1000, moved = false, asking = false, bar = null, count = null;
    const tell = () => { try { localStorage.setItem(STORE, String(seen)); } catch (e) { /* private window */ } }; tell();
    addEventListener('storage', ev => { if (ev.key === STORE && +ev.newValue > seen && +ev.newValue <= Date.now()) { seen = +ev.newValue; } });
    ['pointerdown', 'keydown', 'wheel', 'touchstart'].forEach(k => addEventListener(k, () => { moved = true; }, { passive: true, capture: true }));
    /* stay: this counts as being present. Otherwise the server only says how long is left. */
    const call = async stay => {
      if (asking) { return; } asking = true;
      try {
        const r = await fetch('pulse.php', { headers: stay ? {} : { 'X-Kudix-Live': '1' }, credentials: 'same-origin', cache: 'no-store', redirect: 'manual' });
        if (r.status === 401 || r.type === 'opaqueredirect') { closePage(); return; } if (r.ok) { seen = Date.now() - quiet + (await r.json()).left * 1000; tell(); }
      } catch (e) { /* no connection: asked again at the next look */ } finally { asking = false; }
    };
    const look = () => {
      if (doc.body.classList.contains('k-stop')) { clearInterval(clock); return; } const left = seen + quiet - Date.now();
      if (moved && left < quiet * 2 / 3 && left > 0) { moved = false; call(true); return; }
      if (left <= -1500) { call(false); return; }
      if (left < warn && !bar) {
        bar = make('div', 'k-idle k-noprint'); bar.setAttribute('role', 'alert'); count = make('span'); const yes = make('button', 'btn btn-sm btn-primary', 'Stay signed in'); yes.type = 'button'; yes.addEventListener('click', () => { moved = false; call(true); });
        bar.append(make('span', '', 'Are you still there? This page closes soon.'), count, yes); doc.body.append(bar);
      }
      if (bar) { if (left >= warn) { bar.remove(); bar = null; } else { count.textContent = Math.max(0, Math.ceil(left / 1000)) + ' s'; count.setAttribute('aria-hidden', 'true'); } }
    };
    const clock = setInterval(look, 1000); doc.addEventListener('visibilitychange', () => { if (!doc.hidden) { look(); } });
    /* The Back button may bring a page back from memory after signing out. */
    addEventListener('pageshow', ev => { if (ev.persisted) { call(false); } });
  }

  /* ---------- Live figures ----------
     An open page asks a very small question every few seconds: has anything been recorded? Only then are the parts marked data-live drawn again.
     These requests do not count as activity, so an unattended page still signs out in time. */
  doc.addEventListener('click', e => { if (e.target.closest('[data-print]')) { window.print(); } });
  /* A chosen photo or logo is shown at once, and a large one is made smaller here, so that it uploads fast and fits the limit. The server checks it again. */
  doc.addEventListener('change', async e => {
    const i = e.target; if (!i.matches('input[type=file][data-shrink]')) { return; } const frame = i.closest('.k-pick'), old = () => (frame || i.parentElement).querySelectorAll('.k-chosen').forEach(x => x.remove()); old();
    const f = i.files[0], send = i.form && i.form.querySelector('button:not([type=button])'); if (!f || !/^image\/(png|jpeg)$/.test(f.type) || !window.createImageBitmap) { return; } if (send) { send.disabled = true; }
    const paint = (b, most) => { const k = Math.min(1, most / Math.max(b.width, b.height)), c = doc.createElement('canvas'); c.width = Math.max(1, Math.round(b.width * k)); c.height = Math.max(1, Math.round(b.height * k)); const g = c.getContext('2d'); g.imageSmoothingQuality = 'high'; g.drawImage(b, 0, 0, c.width, c.height); return c; };
    /* Empty borders around a logo are cut off, so that it is not shown smaller than it is. */
    const trim = c => { const w = c.width, h = c.height, p = c.getContext('2d').getImageData(0, 0, w, h).data, same = n => p[3] < 8 ? p[n + 3] < 8 : Math.abs(p[n] - p[0]) + Math.abs(p[n + 1] - p[1]) + Math.abs(p[n + 2] - p[2]) < 30 && p[n + 3] > 247; let l = w, t = h, r = 0, u = 0; for (let y = 0; y < h; y++) { for (let x = 0; x < w; x++) { if (!same((y * w + x) * 4)) { l = Math.min(l, x); r = Math.max(r, x); t = Math.min(t, y); u = Math.max(u, y); } } } if (r - l < 8 || u - t < 8 || (r - l > w * .96 && u - t > h * .96)) { return c; } const o = doc.createElement('canvas'); o.width = r - l + 1; o.height = u - t + 1; o.getContext('2d').drawImage(c, -l, -t); return o; };
    try {
      const b = await createImageBitmap(f, { imageOrientation: 'from-image' }), most = +i.dataset.shrink, big = paint(b, most), cut = i.dataset.trim ? trim(big) : big, seen = paint(cut, 260); seen.className = 'k-chosen'; seen.setAttribute('role', 'img'); seen.setAttribute('aria-label', 'The chosen picture'); old(); if (frame) { frame.querySelector('.k-pick-face').append(seen); } else { i.after(seen); }
      if (f.size > 4e5 || Math.max(b.width, b.height) > most || cut !== big) { const p = await new Promise(r => cut.toBlob(r, f.type, .9)); if (p && (p.size < f.size || cut !== big)) { const d = new DataTransfer(); d.items.add(new File([p], f.name, { type: f.type })); i.files = d.files; } }
    } catch (x) { /* the picture is sent as it is */ } finally { if (send) { send.disabled = false; } }
  });
  /* Sign-in and sign-up pages: once an institution code is typed, the name of that institution appears under the KUDIX logo. */
  const head = doc.querySelector('body.k-auth .k-auth-portal'), codeField = head && doc.querySelector('.k-auth-box input[name=code]');
  if (codeField) {
    let last = codeField.value.trim().toUpperCase(), late = 0;
    const look = async () => {
      const code = codeField.value.trim().toUpperCase(); if (code === last || (code !== '' && !/^[A-Z0-9][A-Z0-9-]{2,19}$/.test(code))) { return; } last = code; let p = {};
      if (code !== '') { const f = new FormData(); f.set('csrf', codeField.form.elements.csrf.value); f.set('step', 'place'); f.set('code', code); try { const r = await fetch(location.pathname, { method: 'POST', body: f, credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(10000) }); if (r.ok) { p = await r.json(); } } catch (x) { /* signing in works without the name */ } } if (code !== last) { return; }
      head.textContent = p.name || head.dataset.where;
    };
    codeField.addEventListener('change', look); codeField.addEventListener('input', () => { clearTimeout(late); late = setTimeout(look, 1200); });
  }
  doc.addEventListener('change', e => { if (e.target.matches('select[data-submit]')) { e.target.form.requestSubmit(); } });
  // Long filter forms show the first box, officer, area and branch, and those in use. The others open with one press.
  doc.querySelectorAll('form.k-filters[method="get"]:not([data-pick])').forEach(f => {
    const boxes = [...f.children].filter(x => x.matches('div') && x.querySelector('input,select')); if (boxes.length < 4) { return; }
    const used = x => [...x.querySelectorAll('input,select')].some(i => i.tagName === 'SELECT' ? i.selectedIndex > 0 : i.value !== ''), away = boxes.slice(1).filter(x => !used(x) && !x.querySelector('select:is([name=officer],[name=cashier],[name=area],[name=branch])')); if (away.length < 2) { return; }
    const more = make('button', 'btn btn-link', 'More filters'); more.type = 'button'; more.setAttribute('aria-expanded', 'false'); away.forEach(x => { x.hidden = true; }); (f.querySelector('.btn') || f.lastElementChild).after(more);
    more.addEventListener('click', () => { const show = away[0].hidden; away.forEach(x => { x.hidden = !show; }); more.setAttribute('aria-expanded', String(show)); more.textContent = show ? 'Fewer filters' : 'More filters'; });
  });
  const badge = content && content.querySelector('.k-title .k-live');
  if (badge) {
    const spots = content.querySelector('[data-live]') ? [...doc.querySelectorAll('[data-live]')] : [];
    const text = badge.querySelector('.k-live-now'); if (spots.length) { badge.title = 'New figures appear here by themselves.'; }
    const rows = part => [...part.querySelectorAll('tbody tr,.k-figures>div,.k-rows>li,.k-meters>li')], ask = url => fetch(url, { headers: { 'X-Kudix-Live': '1' }, credentials: 'same-origin', cache: 'no-store', redirect: 'error' });
    let mark = content.dataset.mark, drawn = Date.now(), gap = 5000, timer = 0, asking = false, over = false, ahead = badge.dataset.now * 1000 - Date.now(), fine = true; if (!spots.length) { gap = 15000; }
    /* The clock shows the time of the institution, taken from the server, as on every receipt. It runs only while the page is connected. */
    const face = new Intl.DateTimeFormat('en-GB', { timeZone: badge.dataset.zone, hour: '2-digit', minute: '2-digit', second: '2-digit' }), clock = () => { if (fine) { text.textContent = 'Live, ' + face.format(Date.now() + ahead); } };
    const state = (name, words) => { fine = name === 'on'; badge.classList.toggle('is-off', !fine); if (fine) { clock(); } else { text.textContent = words; } }; clock(); setInterval(clock, 1000);
    const ended = () => { over = true; state('off', 'You are signed out.'); closePage(); };
    async function draw() {
      const start = performance.now(), r = await ask(location.href.split('#')[0]); if (r.status === 401) { ended(); return; } if (!r.ok) { throw new Error(); }
      const next = new DOMParser().parseFromString(await r.text(), 'text/html');
      spots.forEach(old => {
        const now = next.querySelector('[data-live="' + old.dataset.live + '"]'); if (!now || old.contains(doc.activeElement) || old.querySelector('details[open]')) { return; }
        old.hidden = now.hidden; if (old.innerHTML === now.innerHTML) { return; } if (now.hasAttribute('aria-label')) { old.setAttribute('aria-label', now.getAttribute('aria-label')); }
        const before = new Set(rows(old).map(x => x.textContent)); old.replaceChildren(...now.childNodes);
        rows(old).forEach(x => { if (!before.has(x.textContent)) { x.classList.add('k-fresh'); } });
      });
      doc.dispatchEvent(new CustomEvent('kudix:live', { detail: next })); drawn = Date.now(); gap = Math.min(30000, Math.max(5000, (performance.now() - start) * 8));
    }
    async function tick() {
      clearTimeout(timer); if (doc.hidden || asking || over) { return; } asking = true; let next = gap;
      try {
        const r = await ask('pulse.php'); if (r.status === 401) { ended(); return; } if (!r.ok) { throw new Error(); }
        const said = Date.parse(r.headers.get('Date')); if (said && Math.abs(said - Date.now() - ahead) > 3000) { ahead = said - Date.now(); }
        const said2 = await r.json(), now = said2.mark, day = badge.querySelector('.k-live-day'); if (day && said2.day && !('closed' in day.dataset)) { day.textContent = 'Business date ' + said2.day; } if (spots.length && (now !== mark || Date.now() - drawn > 60000)) { await draw(); mark = now; }
        if (!over) { state('on'); }
      } catch (e) { state('off', 'Not live. Trying again'); next = 15000; } finally { asking = false; if (!over) { timer = setTimeout(tick, next); } }
    }
    doc.addEventListener('visibilitychange', () => { if (!doc.hidden) { tick(); } }); timer = setTimeout(tick, 3000);
  }
})();

// Table headings stay in view. A table that fits moves with the page under the top bar; one that is too wide moves inside its own box.
(() => {
  const doc = document, bar = doc.querySelector('.k-head'), fit = () => {
    doc.documentElement.style.setProperty('--k-top', (bar && getComputedStyle(bar).position === 'sticky' ? Math.round(bar.getBoundingClientRect().height) : 0) + 'px');
    doc.querySelectorAll('.table').forEach(t => {
      if (!t.tHead || t.parentElement.closest('.table')) { return; } const box = t.closest('.table-responsive'), wide = box !== null && t.offsetWidth > box.clientWidth + 1;
      t.classList.toggle('k-still', !wide); t.classList.toggle('k-roll', wide); if (box) { box.classList.toggle('k-box-still', !wide); box.classList.toggle('k-box-roll', wide); if (see && !box.dataset.seen) { box.dataset.seen = '1'; see.observe(box); see.observe(t); } }
    });
  }; let soon = 0; const later = () => { cancelAnimationFrame(soon); soon = requestAnimationFrame(fit); }, see = 'ResizeObserver' in window ? new ResizeObserver(later) : null;
  fit(); addEventListener('resize', later); doc.addEventListener('kudix:live', later); if (see && bar) { see.observe(bar); }
})();

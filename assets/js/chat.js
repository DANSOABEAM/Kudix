/* KUDIX assistant window. It shows what the server answers as plain text, never as HTML. The talk stays in this browser tab until the person signs out or starts again. */
(function () {
  'use strict';
  const doc = document, chat = doc.getElementById('chat'), id = x => doc.getElementById(x), STORE = 'kudixChat', TOUR = 'kudixTour';
  const kept = name => ({ read() { try { return JSON.parse(sessionStorage.getItem(name)); } catch (e) { return null; } }, write(v) { try { sessionStorage.setItem(name, JSON.stringify(v)); } catch (e) { /* private window */ } }, clear() { try { sessionStorage.removeItem(name); } catch (e) { /* private window */ } } });
  const keep = kept(STORE), route = kept(TOUR); if (!chat) { keep.clear(); route.clear(); return; }
  const key = chat.dataset.key || '', box = id('chatBox'), open = id('chatOpen'), talk = id('chatTalk'), form = id('chatForm'), field = form.elements.q, local = id('chatAnswers') ? JSON.parse(id('chatAnswers').textContent) : null, plain = field.placeholder;
  const old = keep.read(); let state = key && old && old.key === key ? old : { key, talk: [] }, busy = false; if (!key || !old || old.key !== key) { keep.clear(); route.clear(); }
  const save = () => { if (key) { state.talk = state.talk.slice(-30); keep.write(state); } }, still = matchMedia('(prefers-reduced-motion:reduce)').matches;
  const make = (tag, name, text) => { const e = doc.createElement(tag); if (name) { e.className = name; } if (text !== undefined) { e.textContent = text; } return e; };
  const press = (name, text, run) => { const b = make('button', name, text); b.type = 'button'; b.addEventListener('click', run); return b; };
  /* Only pages of KUDIX are linked. */
  const safe = to => { try { const u = new URL(to, location.href); return u.origin === location.origin && u.pathname.endsWith('.php') ? u.href : null; } catch (e) { return null; } };
  const link = (name, text, to) => { const a = make('a', name, text); a.href = to; return a; };
  const first = t => t.split(/\s+/).filter(w => /^\p{L}/u.test(w)).slice(0, 2).map(w => w[0]).join('').toUpperCase();

  /* Pages on the internet that an answer relies on. They open in a new tab and are told nothing about KUDIX. */
  function source(s) { let u; try { u = new URL(s[1]); } catch (e) { return null; } if (u.protocol !== 'https:' && u.protocol !== 'http:') { return null; } const a = link('', s[0], u.href); a.target = '_blank'; a.rel = 'noopener noreferrer nofollow'; a.referrerPolicy = 'no-referrer'; a.append(make('small', '', u.hostname.replace(/^www\./, ''))); return a; }
  function copy(text, b) { const done = ok => { b.textContent = ok ? 'Copied' : 'Select the text to copy it'; setTimeout(() => { b.textContent = 'Copy'; }, 2000); }; if (navigator.clipboard && isSecureContext) { navigator.clipboard.writeText(text).then(() => done(true), () => done(false)); return; } const t = make('textarea'); t.value = text; t.className = 'visually-hidden'; box.append(t); t.select(); let ok = false; try { ok = doc.execCommand('copy'); } catch (e) { /* not allowed */ } t.remove(); b.focus({ preventScroll: true }); done(ok); }
  function card(c) {
    const d = make('div', 'k-chat-card'), to = safe(c.to || 'x'), head = to && c.to ? link('k-chat-who', undefined, to) : make('div', 'k-chat-who');
    if ('photo' in c) { const f = make('span', 'k-chat-face', first(c.title)), src = c.photo ? safe(c.photo) : null; f.setAttribute('aria-hidden', 'true'); if (src) { const i = make('img'); i.alt = ''; i.width = 34; i.height = 34; i.addEventListener('error', () => i.remove()); i.src = src; f.append(i); } head.append(f); }
    const t = make('span'); t.append(make('b', '', c.title)); if (c.sub) { t.append(make('small', '', c.sub)); } head.append(t); d.append(head);
    const can = (c.buttons || []).map(b => [b[0], safe(b[1])]).filter(b => b[1]); if (can.length) { const r = make('div', 'k-chat-can'); can.forEach(b => { const a = link('', b[0], b[1]); a.setAttribute('aria-label', b[0] + ', ' + c.title); r.append(a); }); d.append(r); }
    return d;
  }
  /* A small calculator inside the talk. What is typed goes only to the assistant of this page. */
  function sheet(f) {
    const d = make('div', 'k-chat-form'), inputs = {}, go = () => { if (busy) { return; } const v = {}; let miss = null; Object.entries(inputs).forEach(([n, x]) => { v[n] = x.value.trim(); if (!v[n] && !miss) { miss = x; } }); if (miss) { miss.focus(); return; } add({ me: f.fields.map(x => { const e = inputs[x.name]; return e.tagName === 'SELECT' ? e.selectedOptions[0].textContent.split(',')[0] : e.value.trim(); }).join(', ') }); reply('form', '', { form: f.name, ...v }); };
    f.fields.forEach((x, n) => {
      const w = make('label', '', x.label); let e;
      if (x.options) { e = make('select'); x.options.forEach(o => { const p = make('option', '', o[1]); p.value = o[0]; e.append(p); }); if (x.value) { e.value = x.value; } if (e.selectedIndex < 0) { e.selectedIndex = 0; } } else { e = make('input'); e.type = 'text'; e.autocomplete = 'off'; e.maxLength = 20; if (x.number) { e.inputMode = 'decimal'; } e.value = x.value || ''; }
      e.addEventListener('keydown', ev => { if (ev.key === 'Enter') { ev.preventDefault(); go(); } }); inputs[x.name] = e; w.append(e); d.append(w); if (n === 0) { w.className = 'is-wide'; }
    });
    d.append(press('', f.button, go)); return d;
  }
  function draw(m) {
    talk.querySelectorAll('.k-chat-more,.k-chat-not').forEach(x => x.remove());
    if (m.me !== undefined) { talk.append(make('div', 'k-chat-me', m.me)); return; }
    const b = make('div', 'k-chat-it'); if (m.text) { b.append(make('p', '', m.text)); }
    if (m.cards && m.cards.length) { const d = make('div', 'k-chat-cards'); m.cards.forEach(c => d.append(card(c))); b.append(d); }
    if (m.list && m.list.length) { const u = make('ul'); m.list.forEach(x => u.append(make('li', '', x))); b.append(u); }
    if (m.steps && m.steps.length) { const o = make('ol'); m.steps.forEach(x => o.append(make('li', '', x))); b.append(o); }
    if (m.rows && m.rows.length) { const d = make('dl'); m.rows.forEach(r => d.append(make('dt', '', r[0]), make('dd', '', r[1]))); b.append(d); }
    if (m.form) { b.append(sheet(m.form)); }
    const wait = (m.todo || []).map(l => [l[0], safe(l[1])]).filter(l => l[1]); if (wait.length) { const d = make('div', 'k-chat-todo'); if (m.first) { d.append(make('strong', '', 'Waiting for you')); } wait.forEach(l => d.append(link('', l[0], l[1]))); b.append(d); }
    const links = (m.links || []).map(l => [l[0], safe(l[1])]).filter(l => l[1]);
    if (links.length) { const d = make('div', 'k-chat-to'); links.forEach(l => d.append(link('', l[0], l[1]))); if (m.tour) { d.append(press('k-chat-show', 'Show me, step by step', () => { route.write({ page: new URL(links[0][1]).pathname, how: m.text, until: Date.now() + 9e5 }); if (location.href.split('#')[0] === links[0][1].split('#')[0]) { show(false); tour(); } else { location.href = links[0][1]; } })); } b.append(d); }
    const from = (m.sources || []).map(source).filter(Boolean); if (from.length) { const d = make('div', 'k-chat-from'); d.append(make('strong', '', 'Sources'), ...from); b.append(d); }
    if (m.ai) { const d = make('div', 'k-chat-ai'), c = press('', 'Copy', () => copy(m.text, c)); d.append(make('span', '', 'AI answer. Check important facts.'), c); b.append(d); } box.classList.toggle('is-wide', state.talk.some(x => x.ai));
    talk.append(b);
    if (m.guess && m.asked) { talk.append(press('k-chat-not', 'Not what you meant?', () => { if (!busy) { add({ me: 'Not that' }); reply('other', m.asked, { last: m.last || '' }); } })); }
    if (m.more && m.more.length) { const d = make('div', 'k-chat-more'); m.more.forEach(t => { const [say, q] = Array.isArray(t) ? t : [t, t]; d.append(press('', say, () => { field.focus({ preventScroll: true }); ask(q, say); })); }); talk.append(d); }
  }
  const down = () => { talk.scrollTop = talk.scrollHeight; };
  /* An answer longer than the window starts at the question. */
  function add(m) { state.talk.push(m); save(); draw(m); if (m.me === undefined) { const all = talk.querySelectorAll('.k-chat-me,.k-chat-it'), last = all[all.length - 2] || all[0]; down(); if (last && last.offsetTop - talk.offsetTop < talk.scrollTop) { talk.scrollTop = last.offsetTop - talk.offsetTop - 8; } } else { down(); } }

  /* On sign-in pages nobody is known yet, so the few answers are in the page itself. */
  const words = t => t.toLowerCase().replace(/['’]/g, '').split(/[^\p{L}\p{N}]+/u).filter(w => w.length > 2 && !/^(the|and|how|what|can|for|you|are|not|have|does|did|was|with|get|got)$/.test(w)).map(w => w.replace(/(ing|ed|s)$/, ''));
  function here(text) {
    const start = local.topics.map(t => t[0]); if (text === null) { return { text: local.hello, more: start }; }
    const q = words(text), best = local.topics.map(t => { const w = words(t[0] + ' ' + t[1]); return [q.filter(x => w.includes(x)).length + (t[0] === text ? 9 : 0), t]; }).sort((a, b) => b[0] - a[0])[0];
    return best[0] > 0 ? { text: best[1][2], links: best[1][3], more: start.filter(x => x !== best[1][0]).slice(0, 3) } : { text: 'Before you sign in, I can only help with signing in. Is it one of these?', more: start };
  }
  async function send(what, text, extra) {
    if (local) { return here(text); }
    const f = new FormData(form); f.set('do', what); f.set('q', text || ''); f.set('page', location.pathname.split('/').pop()); f.set('last', state.last || ''); f.set('want', what === 'ask' ? state.want || '' : ''); Object.entries(extra || {}).forEach(([k, v]) => f.set(k, v));
    const r = await fetch('assistant.php', { method: 'POST', body: f, credentials: 'same-origin', cache: 'no-store', redirect: 'manual', signal: AbortSignal.timeout(100000) });
    if (r.type === 'opaqueredirect' || r.status === 419) { return { text: 'Your session has ended. Sign in again to go on.', links: [['Sign in', 'login.php']] }; }
    if (!r.ok) { throw new Error(); } return r.json();
  }
  async function reply(what, text, extra) {
    if (busy) { return; } busy = true; const dots = make('div', 'k-chat-it k-chat-wait'); dots.append(make('i'), make('i'), make('i')); const slow = setTimeout(() => { talk.append(dots); down(); }, 180), long = setTimeout(() => { dots.append(make('span', '', 'Thinking…')); down(); }, 2500), longer = setTimeout(() => { dots.lastChild.textContent = 'Still working on it…'; }, 15000); let a, ok = true;
    try { a = await send(what, text, extra); } catch (e) { ok = false; a = { text: 'I cannot answer at the moment. Check your connection and try again.', more: text ? [['Try again', text]] : [] }; }
    clearTimeout(slow); clearTimeout(long); clearTimeout(longer); dots.remove(); busy = false;
    if (ok) { if (a.all) { state.all = a.all; delete a.all; } if (a.todo) { count(a.todo); } state.last = a.last || ''; state.want = a.want || ''; state.hint = a.hint || ''; a.asked = text || ''; a.first = what === 'hello'; hint(); }
    add(a);
  }
  const hint = () => { field.placeholder = state.want && state.hint ? state.hint : plain; };
  function ask(text, say) { text = text.trim(); if (!text || busy) { return; } field.value = ''; guess(); recall = -1; add({ me: (say || text).trim() }); reply('ask', text); }

  /* Questions that fit what is being typed. The arrow keys choose one. */
  const list = make('ul', 'k-chat-guess'); list.id = 'chatGuess'; list.setAttribute('role', 'listbox'); list.setAttribute('aria-label', 'Questions that fit'); list.hidden = true; form.before(list); let picked = -1, recall = -1;
  Object.entries({ role: 'combobox', 'aria-autocomplete': 'list', 'aria-controls': 'chatGuess', 'aria-expanded': 'false' }).forEach(([k, v]) => field.setAttribute(k, v));
  function pick(n) { picked = n; [...list.children].forEach((x, i) => { x.classList.toggle('is-on', i === n); x.setAttribute('aria-selected', String(i === n)); }); if (n < 0) { field.removeAttribute('aria-activedescendant'); } else { field.setAttribute('aria-activedescendant', 'chatGuess' + n); } }
  function guess() {
    const typed = field.value.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean), from = local ? local.topics.map(t => t[0]) : state.all || []; let hits = [];
    if (typed.join('').length > 1 && !state.want) { hits = from.map(q => { const w = q.toLowerCase().split(/[^\p{L}\p{N}]+/u); return [typed.every(x => w.some(y => y.startsWith(x))) ? 1 + (q.toLowerCase().startsWith(typed[0]) ? 1 : 0) : 0, q]; }).filter(x => x[0] && x[1].toLowerCase() !== field.value.trim().toLowerCase()).sort((a, b) => b[0] - a[0] || a[1].length - b[1].length).slice(0, 4).map(x => x[1]); }
    list.replaceChildren(...hits.map((q, n) => { const x = make('li', '', q); x.id = 'chatGuess' + n; x.setAttribute('role', 'option'); x.addEventListener('mousedown', ev => { ev.preventDefault(); ask(q); }); return x; })); list.hidden = hits.length === 0; field.setAttribute('aria-expanded', String(hits.length > 0)); pick(-1);
  }
  field.addEventListener('input', () => { recall = -1; guess(); }); field.addEventListener('blur', () => { list.hidden = true; field.setAttribute('aria-expanded', 'false'); });
  field.addEventListener('keydown', ev => {
    const n = list.hidden ? 0 : list.children.length;
    if (n && (ev.key === 'ArrowDown' || ev.key === 'ArrowUp')) { ev.preventDefault(); pick(ev.key === 'ArrowDown' ? (picked + 2 > n ? -1 : picked + 1) : (picked < 0 ? n - 1 : picked - 1)); return; }
    if (n && ev.key === 'Enter' && picked >= 0) { ev.preventDefault(); ask(list.children[picked].textContent); return; }
    if (n && ev.key === 'Escape') { ev.stopPropagation(); list.hidden = true; field.setAttribute('aria-expanded', 'false'); return; }
    /* The up arrow brings earlier questions back, to change and ask again. */
    if ((ev.key === 'ArrowUp' || ev.key === 'ArrowDown') && (field.value === '' || recall >= 0)) { const said = state.talk.filter(m => m.me !== undefined).map(m => m.me).reverse(), to = recall + (ev.key === 'ArrowUp' ? 1 : -1); if (to < said.length && to >= -1) { ev.preventDefault(); recall = to; field.value = to < 0 ? '' : said[to]; } }
  });

  /* How much waits for this person, as a small number on the button. */
  const badge = make('span', 'k-chat-count'); badge.hidden = true; open.append(badge); const name = open.getAttribute('aria-label');
  function count(todo) { state.todo = todo.length; state.at = Date.now(); save(); badge.hidden = !todo.length; badge.textContent = todo.length; open.setAttribute('aria-label', name + (todo.length ? '. ' + todo.length + (todo.length === 1 ? ' thing waits' : ' things wait') + ' for you' : '')); }
  async function look() { if (local || doc.hidden || busy) { return; } try { const r = await fetch('assistant.php', { headers: { 'X-Kudix-Live': '1' }, credentials: 'same-origin', cache: 'no-store', redirect: 'manual', signal: AbortSignal.timeout(15000) }); if (r.ok) { count((await r.json()).todo || []); } } catch (e) { /* the number stays as it was */ } }
  if (!local) { if (state.at && Date.now() - state.at < 6e4) { count(Array(state.todo || 0).fill(0)); state.at = 0; } setTimeout(look, state.at === 0 ? 2500 : 900); setInterval(look, 18e4); }

  function show(on, focus) {
    box.hidden = !on; chat.classList.toggle('is-open', on); open.setAttribute('aria-expanded', String(on));
    if (on) { if (!talk.childElementCount) { reply('hello', null); } down(); if (focus) { field.focus({ preventScroll: true }); } } else if (focus) { open.focus({ preventScroll: true }); }
  }
  open.addEventListener('click', () => show(true, true)); id('chatClose').addEventListener('click', () => show(false, true));
  id('chatNew').addEventListener('click', () => { if (busy) { return; } state.talk = []; box.classList.remove('is-wide'); state.last = state.want = state.hint = ''; hint(); talk.replaceChildren(); reply('hello', null); field.focus({ preventScroll: true }); });
  /* Taken before the page's own handling of forms, which would show a spinner. */
  form.addEventListener('submit', ev => { ev.preventDefault(); ev.stopPropagation(); ask(field.value); });
  box.addEventListener('keydown', ev => { if (ev.key === 'Escape') { ev.stopPropagation(); show(false, true); } });
  /* A click anywhere beside the box closes it. What was said stays. */
  doc.addEventListener('pointerdown', ev => { if (!box.hidden && !chat.contains(ev.target) && !ev.target.closest('.k-tour')) { show(false); } });

  /* Step by step: points at one field after another of the page's form. It starts only when the person asks for it, and it fills in and sends nothing. */
  function tour() {
    const r = route.read(); if (!r || r.until < Date.now() || r.page !== location.pathname) { route.clear(); return; } const old = doc.querySelector('.k-tour'); if (old) { old.remove(); }
    const seen = x => x.offsetParent !== null && x.getClientRects().length > 0, sets = [...doc.querySelectorAll('main form')].filter(f => !f.closest('.k-chat') && seen(f)).map(f => [f, [...f.querySelectorAll('.k-field')].filter(seen)]).sort((a, b) => b[1].length - a[1].length), best = sets[0]; let at = 0;
    const steps = [], end = f => [...f.querySelectorAll('button:not([type=button]),input[type=submit]')].filter(seen).pop();
    if (best) { best[1].forEach(x => { const l = x.querySelector('label,.form-check-label'), c = x.querySelector('input,select,textarea'), h = x.querySelector('.form-text'); if (l && c) { steps.push([x, c, l.textContent.trim(), [c.type === 'checkbox' || c.type === 'radio' ? 'Tick this if it applies.' : c.tagName === 'SELECT' ? 'Choose one from the list.' : c.type === 'file' ? 'Choose the file.' : c.required ? 'This must be filled in.' : 'Fill this in if you have it.', h ? h.textContent.trim() : ''].filter(Boolean).join(' ')]); } }); const b = end(best[0]); if (b) { steps.push([b, b, 'Finish', 'Check everything, then press “' + b.textContent.trim() + '”.' + (best[0].method === 'post' ? ' Nothing is recorded before that.' : '')]); } }
    const tip = make('div', 'k-tour'), title = make('b'), text = make('p'), row = make('div'), back = press('', 'Back', () => step(at - 1)), next = press('is-main', 'Next', () => step(at + 1)), stop = press('', 'Stop', () => { route.clear(); close(); });
    tip.setAttribute('role', 'dialog'); tip.setAttribute('aria-label', 'Step by step'); title.setAttribute('aria-live', 'polite'); row.append(stop, back, next); tip.append(title, text, row); doc.body.append(tip); tip.addEventListener('keydown', ev => { if (ev.key === 'Escape') { route.clear(); close(); } });
    const clear = () => doc.querySelectorAll('.k-tour-on').forEach(x => x.classList.remove('k-tour-on')), place = () => { const s = steps[at], w = tip.offsetWidth; if (!s) { return; } const q = s[0].getBoundingClientRect(); tip.style.left = Math.max(8, Math.min(q.left, innerWidth - w - 8)) + 'px'; tip.style.top = q.bottom + 10 + tip.offsetHeight > innerHeight && q.top > tip.offsetHeight + 80 ? q.top - tip.offsetHeight - 10 + 'px' : q.bottom + 10 + 'px'; };
    function close() { clear(); removeEventListener('scroll', place, true); removeEventListener('resize', place); tip.remove(); }
    function step(n) {
      clear(); if (!steps.length) { title.textContent = 'On this page'; text.textContent = r.how; back.hidden = next.hidden = true; tip.classList.add('is-free'); route.clear(); return; }
      /* A form that only looks something up is a first step: the guidance goes on after it. */
      if (n >= steps.length) { if (best[0].method === 'post') { route.clear(); } close(); return; }
      at = Math.max(0, n); const s = steps[at]; title.textContent = (at + 1) + ' of ' + steps.length + ': ' + s[2]; text.textContent = s[3]; back.hidden = at === 0; next.textContent = at === steps.length - 1 ? 'Got it' : 'Next'; s[0].classList.add('k-tour-on'); s[0].scrollIntoView({ block: 'center', behavior: still ? 'auto' : 'smooth' }); if (at < steps.length - 1) { s[1].focus({ preventScroll: true }); } place();
    }
    addEventListener('scroll', place, true); addEventListener('resize', place); step(0);
  }

  /* The window stays closed on a new page, so that it never covers a form. What was said is still there. */
  state.talk.forEach(draw); hint(); chat.hidden = false; if (key) { tour(); }
})();

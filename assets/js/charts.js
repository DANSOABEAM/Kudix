/* KUDIX charts. Each <canvas data-chart="ID"> draws the figures in the JSON block with that id. The same figures are on the page as a table. */
(function () {
  'use strict';
  const css = getComputedStyle(document.documentElement), of = name => css.getPropertyValue(name).trim(), dark = () => document.documentElement.dataset.theme === 'dark';
  Chart.defaults.font.family = css.getPropertyValue('--bs-body-font-family'); Chart.defaults.font.size = 12; Chart.defaults.color = () => of('--k-muted');
  /* A colour of KUDIX is given by its name in kudix.css, so that it follows the colour of the institution. */
  /* On a dark ground a dark line is drawn lighter, in the same colour. */
  const tone = name => { const hex = name.startsWith('--') ? of(name) || '#667788' : name; if (!dark() || !/^#[0-9a-f]{6}$/i.test(hex)) { return hex; } const v = [1, 3, 5].map(n => parseInt(hex.slice(n, n + 2), 16)), deep = (.3 * v[0] + .59 * v[1] + .11 * v[2]) / 255, mix = deep < .2 ? .62 : (deep < .4 ? .25 : 0); return '#' + v.map(x => Math.round(x + (255 - x) * mix).toString(16).padStart(2, '0')).join(''); };
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) { Chart.defaults.animation = false; } else { Chart.defaults.animation.duration = 450; }
  const wash = (colour, strength) => ctx => {
    const hex = tone(colour);
    const area = ctx.chart.chartArea; if (!area) { return 'transparent'; }
    const g = ctx.chart.ctx.createLinearGradient(0, area.top, 0, area.bottom), a = v => hex + Math.round(v * 255).toString(16).padStart(2, '0');
    g.addColorStop(0, a(strength)); g.addColorStop(1, a(.02)); return g;
  };
  /* The newest figure carries a dot, so a new entry is easy to notice. */
  const last = v => { for (let n = v.length - 1; n >= 0; n--) { if (v[n] !== null) { return n; } } return -1; };
  document.querySelectorAll('canvas[data-chart]').forEach(canvas => {
    let data = JSON.parse(document.getElementById(canvas.dataset.chart).textContent); const box = canvas.closest('.k-panel'), bars = data.type === 'bar';
    const full = new Intl.NumberFormat('en-GH', { minimumFractionDigits: 2, maximumFractionDigits: 2 }), short = new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 });
    const chart = new Chart(canvas, {
      type: bars ? 'bar' : 'line',
      data: { labels: data.labels, datasets: data.series.map((s, n) => bars
        ? { label: s.name, data: s.values, backgroundColor: () => tone(s.color), borderRadius: 4, maxBarThickness: 18, categoryPercentage: .7, barPercentage: .88 }
        : { label: s.name, data: s.values, borderColor: () => tone(s.color), backgroundColor: s.fill ? wash(s.color, .22) : 'transparent', fill: s.fill ? 'origin' : false, borderWidth: 2, cubicInterpolationMode: 'monotone', pointRadius: c => c.dataIndex === last(c.dataset.data) ? 4 : 0, pointBorderColor: () => of('--k-card'), pointBorderWidth: c => c.dataIndex === last(c.dataset.data) ? 2 : 0, pointHoverRadius: 5, spanGaps: false, pointBackgroundColor: () => tone(s.color), pointHoverBorderColor: () => of('--k-card'), pointHoverBorderWidth: 2, order: s.fill ? n + 1 : 0 }) },
      options: {
        maintainAspectRatio: false, interaction: { mode: 'index', intersect: false },
        scales: {
          x: { grid: { display: false }, border: { color: () => of('--k-line') }, ticks: { maxRotation: 0, autoSkipPadding: 18 } },
          y: { grid: { color: () => of('--k-line') }, border: { display: false }, ticks: { maxTicksLimit: 6, callback: v => short.format(v) } }
        },
        plugins: {
          legend: { display: false },
          tooltip: { backgroundColor: () => of('--k-card'), titleColor: () => of('--k-ink'), bodyColor: () => of('--k-ink'), borderColor: () => of('--k-line'), borderWidth: 1, cornerRadius: 8, padding: 10, usePointStyle: true, boxWidth: 8, boxHeight: 8, callbacks: { label: c => ' ' + c.dataset.label + '  ' + data.currency + ' ' + full.format(c.parsed.y), labelPointStyle: () => ({ pointStyle: 'circle', rotation: 0 }), labelColor: c => ({ borderColor: tone(data.series[c.datasetIndex].color), backgroundColor: tone(data.series[c.datasetIndex].color) }) } }
        }
      }
    });
    /* The buttons choose how many days are shown; 0 is today, hour by hour. The legend shows the total of what is drawn. */
    const buttons = [...box.querySelectorAll('[data-days]')]; let days = Number((buttons.find(b => b.getAttribute('aria-pressed') === 'true') || { dataset: { days: 9999 } }).dataset.days);
    function show() {
      const today = days === 0 && data.today, from = Math.max(0, data.labels.length - days); chart.data.labels = today ? data.today.labels : data.labels.slice(from);
      data.series.forEach((s, n) => { const v = today ? data.today.values[n] : s.values.slice(from), t = box.querySelector('[data-total="' + n + '"]'); chart.data.datasets[n].data = v; if (t) { t.textContent = data.currency + ' ' + full.format(v.reduce((a, x) => a + Math.round((x || 0) * 100), 0) / 100); } });
      chart.update();
    }
    buttons.forEach(b => b.addEventListener('click', () => { buttons.forEach(x => x.setAttribute('aria-pressed', String(x === b))); days = Number(b.dataset.days); show(); }));
    document.addEventListener('kudix:theme', () => chart.update('none'));
    /* New figures move the lines in place. The chosen range stays. */
    document.addEventListener('kudix:live', ev => {
      const next = ev.detail.getElementById(canvas.dataset.chart); if (!next) { return; }
      const fresh = JSON.parse(next.textContent); if (fresh.series.length !== data.series.length) { return; } if (JSON.stringify(fresh) === JSON.stringify(data)) { return; } data = fresh; show();
    });
  });
})();

const $ = (s) => document.querySelector(s);

const clock = $('#clock');
if (clock) { const tick = () => clock.textContent = new Date().toLocaleTimeString('en-GB'); tick(); setInterval(tick, 1000); }

document.querySelectorAll('form[data-confirm]').forEach(f =>
  f.addEventListener('submit', e => { if (!confirm(f.dataset.confirm)) e.preventDefault(); }));
document.querySelectorAll('[data-print]').forEach(b => b.onclick = () => window.print());

const ago = $('[data-ago]');
if (ago && ago.dataset.ago) {
  const min = Math.floor((Date.now() - new Date(ago.dataset.ago.replace(' ', 'T'))) / 60000);
  ago.textContent = min < 1 ? 'الآن' : min < 60 ? `منذ ${min} دقيقة` : min < 1440 ? `منذ ${Math.floor(min / 60)} ساعة` : `منذ ${Math.floor(min / 1440)} يوم`;
}

const drop = $('#drop');
if (drop) {
  const input = drop.querySelector('input');
  const show = () => $('#names').textContent = [...input.files].map(f => f.name).join('، ');
  input.onchange = show;
  ['dragenter', 'dragover'].forEach(n => drop.addEventListener(n, e => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach(n => drop.addEventListener(n, e => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', e => { input.files = e.dataTransfer.files; show(); });
  $('#upload').addEventListener('submit', () => $('.progress').hidden = false);
}

const feed = $('#feed[data-live]');
if (feed) {
  const load = async () => {
    const res = await fetch('/api/activity');
    if (!res.ok) return;
    feed.replaceChildren(...(await res.json()).map(a => {
      const li = document.createElement('li'), s = document.createElement('span'), t = document.createElement('small');
      li.className = a.kind; s.textContent = a.message; t.textContent = a.created.slice(5, 16); t.dir = 'ltr';
      li.append(s, t); return li;
    }));
  };
  load(); setInterval(load, 4000);
}

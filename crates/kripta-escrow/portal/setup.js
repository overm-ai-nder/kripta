'use strict';
const $ = (id) => document.getElementById(id);
const H = { 'Content-Type': 'application/json', 'X-Kripta-Portal': '1' };
let probed = null;

async function api(path, body) {
  const r = await fetch(path, { method: 'POST', credentials: 'same-origin', headers: H, body: JSON.stringify(body) });
  const v = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(v.error || ('Errore ' + r.status));
  return v;
}
function step(id) {
  for (const s of ['step-code', 'step-new', 'step-import', 'step-done']) $(s).classList.toggle('hidden', s !== id);
}
const code = () => $('code').value.trim();
function needCode() {
  $('code-err').textContent = '';
  if (code().replace(/[^0-9a-z]/gi, '').length !== 8) { $('code-err').textContent = 'Inserisci il codice di configurazione (8 caratteri).'; return false; }
  return true;
}
async function busy(btn, fn) {
  btn.disabled = true; const old = btn.textContent; btn.textContent = 'Attendere…';
  try { await fn(); } finally { btn.disabled = false; btn.textContent = old; }
}
function kv(dl, k, v) {
  const dt = document.createElement('dt'); dt.textContent = k;
  const dd = document.createElement('dd'); dd.textContent = v; dl.append(dt, dd);
}
function done(lines, fp) {
  const box = $('done-info'); box.replaceChildren();
  for (const [cls, text] of lines) { const d = document.createElement('div'); d.className = 'status ' + cls; d.textContent = text; box.append(d); }
  $('done-fp').textContent = fp;
  step('step-done');
}

$('go-new').addEventListener('click', () => { if (needCode()) step('step-new'); });
$('go-import').addEventListener('click', () => { if (needCode()) step('step-import'); });
document.querySelectorAll('[data-back]').forEach((b) => b.addEventListener('click', () => step('step-code')));
$('reload').addEventListener('click', () => location.reload());

$('new-form').addEventListener('submit', (e) => {
  e.preventDefault(); $('new-err').textContent = '';
  if ($('n-pw').value !== $('n-pw2').value) { $('new-err').textContent = 'Le password non coincidono.'; return; }
  busy(e.submitter || $('new-form').querySelector('[type=submit]'), async () => {
    try {
      const r = await api('/setup/api/new', { code: code(), host: $('n-host').value.trim(), organization: $('n-org').value.trim(),
        admin: $('n-admin').value.trim(), password: $('n-pw').value });
      $('n-pw').value = ''; $('n-pw2').value = '';
      done([['okb', 'Server creato. Dalla console (scheda Token) crea i file di configurazione per le postazioni.'],
        ['warnb', 'Conserva una copia della chiave privata del server fuori da questa macchina: console › Chiave del server (dalla console aperta sul server stesso) oppure «kripta-escrow key export».'],
        ['okb', `Impronta della firma delle configurazioni: ${r.signing_fingerprint}`]], r.fingerprint);
    } catch (err) { $('new-err').textContent = err.message; }
  });
});

$('probe-form').addEventListener('submit', (e) => {
  e.preventDefault(); $('probe-err').textContent = '';
  busy(e.submitter || $('probe-form').querySelector('[type=submit]'), async () => {
    try {
      probed = await api('/setup/api/probe', { code: code(), address: $('i-addr').value.trim() });
      const dl = $('probe-info'); dl.replaceChildren();
      kv(dl, 'Server', probed.address);
      kv(dl, 'Organizzazione', probed.organization || '—');
      kv(dl, 'Versione', probed.server_version || '—');
      kv(dl, 'Impronta del certificato', probed.fingerprint);
      $('i-fp-ok').checked = false; $('i-pw').value = '';
      $('probe-form').classList.add('hidden'); $('import-form').classList.remove('hidden');
    } catch (err) { $('probe-err').textContent = err.message; }
  });
});
$('i-change').addEventListener('click', () => { probed = null; $('import-form').classList.add('hidden'); $('probe-form').classList.remove('hidden'); });

$('import-form').addEventListener('submit', (e) => {
  e.preventDefault(); $('import-err').textContent = '';
  if (!probed) return;
  busy($('i-go'), async () => {
    try {
      const r = await api('/setup/api/import', { code: code(), address: probed.address, fingerprint: probed.fingerprint,
        username: $('i-user').value.trim(), password: $('i-pw').value });
      $('i-pw').value = '';
      const lines = [['okb', `Importati ${r.records} record (${r.organization || 'organizzazione senza nome'}): postazioni ${r.tables.devices ?? 0}, chiavi di ripristino ${r.tables.escrow ?? 0}, operatori ${r.tables.users ?? 0}.`]];
      lines.push(r.source_wiped ? ['okb', 'Il vecchio server ha cancellato i propri dati e si è fermato.'] : ['errb', 'Il vecchio server NON ha confermato la cancellazione: spegnilo e cancellane la cartella a mano.']);
      lines.push(['warnb', `Ora sposta il port forwarding della porta ${r.port} del router verso questo server. Indirizzo per le postazioni: ${r.public_host}.`]);
      for (const w of r.warnings) lines.push(['warnb', w]);
      done(lines, r.fingerprint);
    } catch (err) { $('import-err').textContent = err.message; }
  });
});

'use strict';
const $ = (id) => document.getElementById(id);
const H = { 'Content-Type': 'application/json', 'X-Kripta-Portal': '1' };
let me = null, revealId = null;

async function api(path, opts = {}) {
  const r = await fetch(path, { credentials: 'same-origin', ...opts, headers: { ...H, ...(opts.headers || {}) } });
  const body = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== '/helpdesk/login') { show(false); }
  if (!r.ok) throw new Error(body.error || ('Errore ' + r.status));
  return body;
}
const fmtDate = (u) => new Date(u * 1000).toLocaleString('it-IT');
const fmtSize = (b) => b >= 1e12 ? (b / 1e12).toFixed(1) + ' TB' : (b / 1e9).toFixed(1) + ' GB';
function td(text, cls) { const e = document.createElement('td'); e.textContent = text; if (cls) e.className = cls; return e; }

function show(loggedIn) {
  $('login-view').classList.toggle('hidden', loggedIn);
  $('app-view').classList.toggle('hidden', !loggedIn);
  $('who').classList.toggle('hidden', !loggedIn);
  $('logout').classList.toggle('hidden', !loggedIn);
  if (loggedIn) {
    $('who').textContent = me.user + (me.role === 'admin' ? ' (amministratore)' : '');
    document.querySelectorAll('.admin-only').forEach((x) => x.classList.toggle('hidden', me.role !== 'admin'));
    search();
  }
}

$('login-form').addEventListener('submit', async (e) => {
  e.preventDefault(); $('login-err').textContent = '';
  try {
    me = await api('/helpdesk/login', { method: 'POST', body: JSON.stringify({ username: $('lu').value, password: $('lp').value }) });
    $('lp').value = ''; show(true);
  } catch (err) { $('login-err').textContent = err.message; }
});
$('logout').addEventListener('click', async () => { await api('/helpdesk/logout', { method: 'POST' }).catch(() => {}); me = null; show(false); });

async function search() {
  const rows = await api('/helpdesk/api/escrows?q=' + encodeURIComponent($('q').value)).catch(() => []);
  const tb = $('rows'); tb.replaceChildren();
  $('empty').classList.toggle('hidden', rows.length > 0);
  for (const r of rows) {
    const tr = document.createElement('tr');
    tr.append(td(fmtDate(r.received_unix)), td(r.username), td(r.hostname + ' · ' + r.os),
      td(`${r.device_label || '—'} · ${r.device_model || ''} ${r.device_serial ? '(S/N ' + r.device_serial + ')' : ''} · ${fmtSize(r.device_size)}`),
      td(r.volume_id, 'mono'));
    const c = document.createElement('td'); const b = document.createElement('button');
    b.className = 'primary small'; b.textContent = 'Chiave…';
    b.addEventListener('click', () => openReveal(r)); c.append(b); tr.append(c); tb.append(tr);
  }
}
$('search-form').addEventListener('submit', (e) => { e.preventDefault(); search(); });

function openReveal(r) {
  revealId = r.id;
  $('reveal-target').textContent = `${r.device_label || 'Dispositivo'} — ${r.username}@${r.hostname} — volume ${r.volume_id}`;
  $('rt').value = ''; $('rr').value = ''; $('reveal-err').textContent = '';
  $('reveal-result').classList.add('hidden'); $('reveal-go').classList.remove('hidden');
  $('reveal-dlg').showModal();
}
$('reveal-close').addEventListener('click', () => { $('reveal-key').textContent = ''; $('reveal-dlg').close(); });
$('reveal-form').addEventListener('submit', async (e) => {
  e.preventDefault(); $('reveal-err').textContent = '';
  try {
    const r = await api(`/helpdesk/api/escrows/${revealId}/reveal`, { method: 'POST', body: JSON.stringify({ reason: $('rr').value, ticket: $('rt').value }) });
    $('reveal-key').textContent = r.recovery_key;
    $('reveal-result').classList.remove('hidden'); $('reveal-go').classList.add('hidden');
  } catch (err) { $('reveal-err').textContent = err.message; }
});

const TABS = ['keys', 'devices', 'tokens', 'server', 'policy', 'backup', 'custody', 'audit'];
const loaders = {
  keys: search,
  devices: loadDevices,
  tokens: loadTokens,
  server: loadServer,
  backup: loadBackup,
  policy: loadPolicy,
  custody: () => {},
  audit: async () => {
    const rows = await api('/helpdesk/api/audit').catch(() => []);
    const tb = $('audit-rows'); tb.replaceChildren();
    for (const a of rows) { const tr = document.createElement('tr'); tr.append(td(fmtDate(a.ts)), td(a.actor), td(a.action), td(a.target, 'mono'), td(a.detail), td(a.ip)); tb.append(tr); }
  },
};
document.querySelectorAll('.tab').forEach((t) => t.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach((x) => x.classList.toggle('active', x === t));
  for (const k of TABS) $('tab-' + k).classList.toggle('hidden', k !== t.dataset.tab);
  loaders[t.dataset.tab]();
}));

const badge = (on, yes, no) => { const b = document.createElement('span'); b.className = 'badge' + (on ? '' : ' off'); b.textContent = on ? yes : no; return b; };
const cell = (...nodes) => { const c = document.createElement('td'); c.append(...nodes); return c; };
const btn = (text, cls, fn) => { const b = document.createElement('button'); b.className = cls; b.textContent = text; b.type = 'button'; b.addEventListener('click', fn); return b; };

/* ------------------------------------------------ Postazioni */
async function loadDevices() {
  const rows = await api('/helpdesk/api/devices?q=' + encodeURIComponent($('dq').value)).catch(() => []);
  const tb = $('dev-rows'); tb.replaceChildren();
  $('dev-empty').classList.toggle('hidden', rows.length > 0);
  for (const d of rows) {
    const tr = document.createElement('tr');
    const action = document.createElement('div'); action.className = 'rowbtns';
    if (me.role === 'admin' && !d.revoked) action.append(btn('Revoca…', 'ghost small', async () => {
      if (!confirm(`Revocare la postazione ${d.hostname}?\nNon potrà più depositare chiavi finché non riceve un nuovo file di configurazione.`)) return;
      try { await api(`/helpdesk/api/devices/${encodeURIComponent(d.id)}/revoke`, { method: 'POST' }); } catch (e) { alert(e.message); }
      loadDevices();
    }));
    if (me.role === 'admin') action.append(btn('Elimina…', 'ghost small danger', async () => {
      const warn = d.revoked ? '' : '\nLa postazione è ancora attiva: come con la revoca non potrà più usare il server finché non si registra di nuovo con un file di configurazione valido.';
      if (!confirm(`Eliminare la postazione ${d.hostname} e il suo certificato?${warn}\nLe chiavi di ripristino già depositate restano. L'operazione resta nel registro.`)) return;
      try { await api(`/helpdesk/api/devices/${encodeURIComponent(d.id)}/delete`, { method: 'POST' }); } catch (e) { alert(e.message); }
      loadDevices();
    }));
    const host = document.createElement('div'); host.textContent = `${d.hostname} · ${d.os}`;
    const id = document.createElement('div'); id.className = 'muted mono'; id.textContent = d.id;
    tr.append(cell(host, id), td(d.username), td(fmtDate(d.enrolled_unix)), td(fmtDate(d.last_seen_unix) + (d.last_ip ? ' · ' + d.last_ip : '')),
      td(d.token_name || '#' + d.token_id),
      cell(badge(!d.revoked, 'Attiva', 'Revocata' + (d.revoked_by ? ' da ' + d.revoked_by : ''))), cell(action));
    tb.append(tr);
  }
}
$('dev-search').addEventListener('submit', (e) => { e.preventDefault(); loadDevices(); });

/* ------------------------------------------------ Token */
async function loadTokens() {
  const rows = await api('/helpdesk/api/tokens').catch(() => []);
  const tb = $('tok-rows'); tb.replaceChildren();
  $('tok-empty').classList.toggle('hidden', rows.length > 0);
  const now = Date.now() / 1000;
  for (const k of rows) {
    const expired = k.expires_unix && k.expires_unix < now;
    const full = k.max_uses && k.uses >= k.max_uses;
    const active = !k.revoked && !expired && !full;
    const state = k.revoked ? 'Revocato' : expired ? 'Scaduto' : full ? 'Esaurito' : 'Attivo';
    const action = document.createElement('div'); action.className = 'rowbtns';
    if (!k.revoked) action.append(btn('Revoca', 'ghost small', async () => {
      if (!confirm(`Revocare il token "${k.name}"?\nLe postazioni già registrate continuano a funzionare; il file non potrà più registrarne di nuove.`)) return;
      try { await api(`/helpdesk/api/tokens/${k.id}/revoke`, { method: 'POST' }); } catch (e) { alert(e.message); }
      loadTokens();
    }));
    action.append(btn('Elimina…', 'ghost small danger', async () => {
      const warn = active ? '\nIl file è ancora valido: dopo l\'eliminazione non potrà più registrare postazioni.' : '';
      if (!confirm(`Eliminare il file di configurazione "${k.name}"?${warn}\nLe postazioni già registrate continuano a funzionare. L'operazione resta nel registro.`)) return;
      try { await api(`/helpdesk/api/tokens/${k.id}/delete`, { method: 'POST' }); } catch (e) { alert(e.message); }
      loadTokens();
    }));
    const tr = document.createElement("tr");
    tr.append(td(k.name), td(fmtDate(k.created_unix) + ' · ' + k.created_by), td(k.expires_unix ? fmtDate(k.expires_unix) : 'Nessuna'),
      td(k.uses + ' / ' + (k.max_uses || '∞')), cell(badge(active, state, state)), cell(action));
    tb.append(tr);
  }
}
let lastPkg = null;
function download(pkg) {
  const url = URL.createObjectURL(new Blob([pkg.package], { type: 'application/json' }));
  const a = document.createElement('a'); a.href = url; a.download = pkg.filename; document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
const HOST_KEY = 'kripta.tokenHost';
$('tok-new').addEventListener('click', async () => {
  lastPkg = null; $('tn').value = ''; $('te').value = 30; $('tm').value = 25; $('tw').checked = true; $('tok-err').textContent = '';
  $('tok-fields').classList.remove('hidden'); $('tok-result').classList.add('hidden'); $('tok-go').classList.remove('hidden');
  // Indirizzo proposto: l'ultimo usato in questo browser, altrimenti quello configurato sul server.
  const s = await api('/helpdesk/api/server').catch(() => null);
  let saved = ''; try { saved = localStorage.getItem(HOST_KEY) || ''; } catch { /* archiviazione non disponibile */ }
  $('th').value = saved || (s && s.public_host) || '';
  $('th-port').textContent = s ? ` (${s.port})` : '';
  $('tok-dlg').showModal();
});
$('tok-close').addEventListener('click', () => { lastPkg = null; $('tok-dlg').close(); loadTokens(); });
$('tok-again').addEventListener('click', () => lastPkg && download(lastPkg));
$('tok-form').addEventListener('submit', async (e) => {
  e.preventDefault(); $('tok-err').textContent = '';
  try {
    lastPkg = await api('/helpdesk/api/tokens', { method: 'POST', body: JSON.stringify({
      name: $('tn').value, host: $('th').value.trim(), expires_days: +$('te').value || 0, max_uses: +$('tm').value || 0,
      full_wipe: $('tw').checked }) });
    download(lastPkg);
    try { localStorage.setItem(HOST_KEY, lastPkg.host); } catch { /* archiviazione non disponibile */ }
    $('tok-srv').textContent = `${lastPkg.host.includes(':') ? `[${lastPkg.host}]` : lastPkg.host}:${lastPkg.port}`;
    $('tok-fp').textContent = lastPkg.signer_fingerprint;
    $('tok-fields').classList.add('hidden'); $('tok-result').classList.remove('hidden'); $('tok-go').classList.add('hidden');
  } catch (err) { $('tok-err').textContent = err.message; }
});

/* ------------------------------------------------ Server */
async function loadServer() {
  const s = await api('/helpdesk/api/server').catch(() => null);
  const dl = $('srv-info'); dl.replaceChildren();
  if (!s) return;
  const kv = (k, v) => { const dt = document.createElement('dt'); dt.textContent = k; const dd = document.createElement('dd'); dd.textContent = v; dl.append(dt, dd); };
  kv('Organizzazione', s.organization || '—');
  kv('Indirizzo per i client', s.public_host || '— (non configurato)');
  kv('Porta', String(s.port));
  for (const l of s.legacy) kv('Porta in dismissione', `${l.port} — attiva fino al ${fmtDate(l.until_unix)}`);
  kv('Canale', s.tls ? 'TLS integrato (certificato verificato tramite impronta)' : 'HTTP — solo dietro reverse proxy TLS');
  kv('Impronta del certificato', s.fingerprint || '—');
  kv('Impronta della firma', s.signing_fingerprint || '—');
  $('srv-migrating').classList.toggle('hidden', !s.migrating);
  $('pp').value = '';
  loadUpdate();
}

/* Aggiornamenti di Kripta su questo server. */
function renderUpdate(u) {
  const c = u.check || {};
  const dl = $('upd-info'); dl.replaceChildren();
  const kv = (k, v) => { const dt = document.createElement('dt'); dt.textContent = k; const dd = document.createElement('dd'); dd.textContent = v; dl.append(dt, dd); };
  kv('Versione in uso', c.current || '—');
  kv('Ultima versione', c.error ? `controllo non riuscito: ${c.error}` : c.latest ? `${c.latest} (${c.date})` : '—');
  if (c.checked_unix) kv('Ultimo controllo', fmtDate(c.checked_unix));
  if (c.available && c.notes) kv('Novità', c.notes);
  const st = $('upd-status'); st.className = 'status hidden';
  const say = (cls, text) => { st.className = 'status ' + cls; st.textContent = text; };
  const inst = u.installing || {};
  if (inst.status === 'running') say('warnb', `Installazione di Kripta ${inst.version} in corso (avviata ${fmtDate(inst.started_unix)}): il server si riavvia da solo.`);
  else if (inst.status === 'failed') say('errb', `L'installazione di Kripta ${inst.version} avviata ${fmtDate(inst.started_unix)} non si è conclusa. Riprova o installa il pacchetto a mano.`);
  else if (c.available && !c.supported) say('warnb', `È disponibile Kripta ${c.latest}. Questa installazione non si aggiorna da sola: scarica il pacchetto da kripta.bytenooks.com.`);
  else if (c.available) say('warnb', `È disponibile Kripta ${c.latest}.`);
  else if (c.latest && !c.error) say('okb', 'Kripta è aggiornato.');
  $('upd-install').classList.toggle('hidden', !(c.available && c.supported && inst.status !== 'running'));
  $('upd-auto').checked = !!u.auto_install; $('upd-hour').value = u.hour ?? 3;
}
async function loadUpdate() {
  try { renderUpdate(await api('/helpdesk/api/update')); } catch (e) { $('upd-err').textContent = e.message; }
}
$('upd-check').addEventListener('click', async () => {
  $('upd-err').textContent = ''; $('upd-ok').textContent = ''; $('upd-check').disabled = true;
  try { renderUpdate(await api('/helpdesk/api/update/check', { method: 'POST' })); } catch (e) { $('upd-err').textContent = e.message; }
  $('upd-check').disabled = false;
});
$('upd-install').addEventListener('click', async () => {
  $('upd-err').textContent = ''; $('upd-ok').textContent = '';
  if (!confirm('Installare ora la nuova versione di Kripta?\nIl server si ferma per circa un minuto e poi riparte da solo.')) return;
  $('upd-install').disabled = true; $('upd-ok').textContent = 'Download e verifica del pacchetto in corso…';
  try {
    const r = await api('/helpdesk/api/update/install', { method: 'POST' });
    $('upd-ok').textContent = `Installazione di Kripta ${r.version} avviata: il server si riavvia da solo. Ricarica la pagina tra un paio di minuti.`;
    loadUpdate();
  } catch (e) { $('upd-ok').textContent = ''; $('upd-err').textContent = e.message; }
  $('upd-install').disabled = false;
});
$('upd-form').addEventListener('submit', async (e) => {
  e.preventDefault(); $('upd-err').textContent = ''; $('upd-ok').textContent = '';
  try {
    renderUpdate(await api('/helpdesk/api/update/config', { method: 'POST', body: JSON.stringify({ auto_install: $('upd-auto').checked, hour: Math.max(0, Math.min(23, parseInt($('upd-hour').value, 10) || 0)) }) }));
    $('upd-ok').textContent = 'Impostazioni degli aggiornamenti salvate.';
  } catch (err) { $('upd-err').textContent = err.message; }
});
$('port-form').addEventListener('submit', async (e) => {
  e.preventDefault(); $('port-err').textContent = ''; $('port-ok').textContent = '';
  const port = +$('pp').value, days = +$('pd').value;
  if (!confirm(`Spostare il server sulla porta ${port}?` + (days ? `\nLa porta attuale resta attiva per ${days} giorni.` : '\nLa porta attuale viene chiusa SUBITO: le postazioni non la troveranno più.'))) return;
  try {
    await api('/helpdesk/api/server/port', { method: 'POST', body: JSON.stringify({ port, transition_days: days }) });
    $('port-ok').textContent = `Il server è ora in ascolto sulla porta ${port}.`;
    if (location.port && +location.port !== port && days === 0) location.port = port;
    loadServer();
  } catch (err) { $('port-err').textContent = err.message; }
});

api('/helpdesk/api/me').then((m) => { me = m; show(true); }).catch(() => show(false));

/* ------------------------------------------------ Backup */
const fmtBytes = (b) => b >= 1e6 ? (b / 1e6).toFixed(1) + ' MB' : b >= 1e3 ? (b / 1e3).toFixed(0) + ' KB' : b + ' B';
let bkData = null;
function bkShowDest() {
  const d = $('bk-dest').value;
  document.querySelectorAll('#bk-form fieldset[data-dest]').forEach((f) => f.classList.toggle('hidden', f.dataset.dest !== d));
}
$('bk-dest').addEventListener('change', bkShowDest);
async function loadBackup() {
  try { bkData = await api('/helpdesk/api/backup'); } catch (e) { $('bk-err').textContent = e.message; return; }
  const b = bkData.backup, a = bkData.alerts, st = bkData.status;
  $('bk-enabled').checked = b.enabled; $('bk-time').value = b.time; $('bk-dest').value = b.destination;
  $('bk-folder').value = b.folder || '';
  $('s3-endpoint').value = b.s3.endpoint; $('s3-region').value = b.s3.region; $('s3-bucket').value = b.s3.bucket; $('s3-prefix').value = b.s3.prefix;
  $('s3-access').value = b.s3.access_key; $('s3-secret').value = ''; $('s3-path').checked = b.s3.path_style;
  $('s3-secret').placeholder = bkData.has_s3_secret ? '•••••••• (invariata)' : '';
  $('sf-host').value = b.sftp.host; $('sf-port').value = b.sftp.port; $('sf-user').value = b.sftp.user; $('sf-path').value = b.sftp.path;
  $('sf-pub').textContent = bkData.ssh_public_key || ''; $('sf-pub').classList.toggle('hidden', !bkData.ssh_public_key);
  $('bk-kd').value = b.keep_daily; $('bk-kw').value = b.keep_weekly; $('bk-km').value = b.keep_monthly;
  $('al-enabled').checked = a.enabled; $('al-host').value = a.smtp_host; $('al-port').value = a.smtp_port; $('al-sec').value = a.security;
  $('al-from').value = a.from; $('al-user').value = a.user; $('al-pass').value = ''; $('al-to').value = (a.to || []).join(', ');
  $('al-pass').placeholder = bkData.has_smtp_password ? '•••••••• (invariata)' : ''; $('al-ok').checked = a.notify_success;
  bkShowDest();
  const box = $('bk-status'); box.replaceChildren();
  const line = (cls, text) => { const d = document.createElement('div'); d.className = 'status ' + cls; d.textContent = text; box.append(d); };
  line('okb', `Archivio: ${bkData.storage}`);
  if (!st.enabled) line('warnb', 'Il backup pianificato è disattivato.' + (bkData.storage_kind !== 'sqlite' ? ' Con un database del cliente il backup del database è a cura del cliente; il backup Kripta resta disponibile come copia aggiuntiva.' : ''));
  else if (st.last_error) line('errb', `Ultimo backup NON riuscito: ${st.last_error}`);
  else if (st.last_ok_unix) line('okb', `Ultimo backup riuscito: ${fmtDate(st.last_ok_unix)}` + (st.next_unix ? ` · prossimo: ${fmtDate(st.next_unix)}` : ''));
  else line('warnb', 'Nessun backup ancora eseguito.' + (st.next_unix ? ` Prossimo: ${fmtDate(st.next_unix)}` : ''));
  if (st.enabled && st.same_disk) line('warnb', 'La destinazione è sullo stesso disco del server: configura una cartella di rete, un archivio S3 o un server SFTP.');
  const tb = $('bk-rows'); tb.replaceChildren();
  for (const r of bkData.runs) {
    const tr = document.createElement('tr');
    tr.append(td(fmtDate(r.started_unix)), cell(badge(r.ok, 'Riuscito', r.finished_unix ? 'Errore' : 'In corso')), td(r.trigger), td(r.file, 'mono'),
      td(r.records ? String(r.records) : ''), td(r.size ? fmtBytes(r.size) : ''), td(r.ok ? r.destination : (r.error || r.destination)));
    tb.append(tr);
  }
}
function bkPayload() {
  const n = (id) => +$(id).value || 0;
  return {
    backup: {
      enabled: $('bk-enabled').checked, time: $('bk-time').value, destination: $('bk-dest').value, folder: $('bk-folder').value.trim(),
      keep_daily: n('bk-kd'), keep_weekly: n('bk-kw'), keep_monthly: n('bk-km'),
      s3: { endpoint: $('s3-endpoint').value.trim(), region: $('s3-region').value.trim(), bucket: $('s3-bucket').value.trim(), prefix: $('s3-prefix').value.trim(),
        access_key: $('s3-access').value.trim(), secret_key: $('s3-secret').value, path_style: $('s3-path').checked },
      sftp: { host: $('sf-host').value.trim(), port: n('sf-port') || 22, user: $('sf-user').value.trim(), path: $('sf-path').value.trim(), key_file: '' },
    },
    alerts: {
      enabled: $('al-enabled').checked, smtp_host: $('al-host').value.trim(), smtp_port: n('al-port') || 587, security: $('al-sec').value,
      user: $('al-user').value.trim(), password: $('al-pass').value, from: $('al-from').value.trim(),
      to: $('al-to').value.split(',').map((x) => x.trim()).filter(Boolean), notify_success: $('al-ok').checked,
    },
  };
}
function bkMsg(ok, text) { $('bk-err').textContent = ok ? '' : text; $('bk-ok').textContent = ok ? text : ''; }
async function bkAction(btn, path, body, done) {
  btn.disabled = true; const old = btn.textContent; btn.textContent = 'Attendere…'; bkMsg(true, '');
  try { const r = await api(path, { method: 'POST', body: body ? JSON.stringify(body) : undefined }); done(r); }
  catch (e) { bkMsg(false, e.message); }
  btn.disabled = false; btn.textContent = old;
}
$('bk-form').addEventListener('submit', (e) => { e.preventDefault(); bkAction(e.submitter || $('bk-form').querySelector('[type=submit]'), '/helpdesk/api/backup/config', bkPayload(), () => { bkMsg(true, 'Configurazione salvata.'); loadBackup(); }); });
$('bk-test').addEventListener('click', () => bkAction($('bk-test'), '/helpdesk/api/backup/test', bkPayload(), (r) => bkMsg(true, r.message)));
$('bk-mail').addEventListener('click', () => bkAction($('bk-mail'), '/helpdesk/api/backup/test-email', bkPayload(), (r) => bkMsg(true, r.message)));
$('bk-now').addEventListener('click', () => bkAction($('bk-now'), '/helpdesk/api/backup/run', null, (r) => { bkMsg(true, `Backup completato: ${r.file} (${r.records} record, ${fmtBytes(r.size)}).`); loadBackup(); }));
$('sf-keygen').addEventListener('click', () => bkAction($('sf-keygen'), '/helpdesk/api/backup/sshkey', null, (r) => {
  $('sf-pub').textContent = r.public_key; $('sf-pub').classList.remove('hidden'); bkMsg(true, 'Chiave SSH pronta: aggiungi la chiave pubblica sul server SFTP.');
}));

/* ------------------------------------------------ Custodia della chiave */
const SVGNS = 'http://www.w3.org/2000/svg';
function qrSvg(m) {
  const n = m.length + 8;
  const svg = document.createElementNS(SVGNS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${n} ${n}`); svg.setAttribute('width', '200'); svg.setAttribute('height', '200'); svg.setAttribute('shape-rendering', 'crispEdges');
  const bg = document.createElementNS(SVGNS, 'rect'); bg.setAttribute('width', n); bg.setAttribute('height', n); bg.setAttribute('fill', '#fff'); svg.append(bg);
  let d = '';
  m.forEach((row, y) => row.forEach((on, x) => { if (on) d += `M${x + 4} ${y + 4}h1v1h-1z`; }));
  const p = document.createElementNS(SVGNS, 'path'); p.setAttribute('d', d); p.setAttribute('fill', '#000'); svg.append(p);
  return svg;
}
const elt = (tag, text, cls) => { const e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; };
$('cu-form').addEventListener('submit', async (e) => {
  e.preventDefault(); $('cu-err').textContent = '';
  const [k, n] = $('cu-mode').value.split('-').map(Number);
  let c;
  try { c = await api('/helpdesk/api/custody', { method: 'POST', body: JSON.stringify({ password: $('cu-pw').value, threshold: k, shares: n }) }); }
  catch (err) { $('cu-err').textContent = err.message; return; }
  finally { $('cu-pw').value = ''; }
  const box = $('cu-sheets'); box.replaceChildren();
  for (const s of c.sheets) {
    const sh = elt('section', null, 'sheet');
    sh.append(elt('h3', c.total === 1 ? 'Kripta Server — copia della chiave privata' : `Kripta Server — quota ${s.index} di ${s.total}`));
    sh.append(elt('p', `${c.organization || ''} · chiave ${c.key_id} · creata il ${c.created}`, 'muted'));
    const row = elt('div', null, 'row'); row.append(qrSvg(s.qr));
    const info = elt('div');
    info.append(elt('p', c.total === 1 ? 'Questo foglio da solo ricostruisce la chiave: conservarlo in cassaforte.'
      : `Servono ${s.threshold} quote qualsiasi su ${s.total}. Una quota da sola non rivela nulla.`));
    info.append(elt('p', 'Custode: ______________________________'));
    info.append(elt('p', 'Data consegna: ____________  Firma: ____________________'));
    row.append(info); sh.append(row);
    sh.append(elt('p', 'Dati per la trascrizione a mano:')); sh.append(elt('pre', s.grouped));
    sh.append(elt('p', `Controllo: ${s.checksum} · indice ${s.index} · soglia ${s.threshold}/${s.total}`));
    sh.append(elt('p', 'Testo completo:')); sh.append(elt('pre', s.code, 'code'));
    box.append(sh);
  }
  $('cu-actions').classList.remove('hidden');
});
$('cu-print').addEventListener('click', () => window.print());
$('cu-clear').addEventListener('click', () => { $('cu-sheets').replaceChildren(); $('cu-actions').classList.add('hidden'); });

/* ------------------------------------------------ Criteri USB */
async function loadPolicy() {
  try {
    const r = await api('/helpdesk/api/policy');
    $('po-autorun').checked = r.policy.block_autorun; $('po-hid').checked = r.policy.block_new_hid;
    $('po-av').checked = r.policy.av_scan; $('po-action').value = r.policy.av_action;
    $('po-profile').value = r.policy.encryption_profile || 'standard'; $('po-auto').checked = !!r.policy.auto_unlock;
    $('po-cache').value = r.policy.unlock_cache_days ?? 7; $('po-company').checked = !!r.policy.company_usb_only;
    $('po-tm').value = r.policy.time_machine || 'ignore'; $('po-fido').checked = !!r.policy.allow_security_keys;
    $('po-kit').checked = !!r.policy.open_kit;
    $('po-updates').value = r.policy.client_updates || 'notify';
    $('po-ok').textContent = r.issued_unix ? `Ultima modifica: ${fmtDate(r.issued_unix)}` : 'Criteri predefiniti (mai modificati).';
  } catch (e) { $('po-err').textContent = e.message; }
}
$('po-form').addEventListener('submit', async (e) => {
  e.preventDefault(); $('po-err').textContent = ''; $('po-ok').textContent = '';
  try {
    const r = await api('/helpdesk/api/policy', { method: 'POST', body: JSON.stringify({
      block_autorun: $('po-autorun').checked, block_new_hid: $('po-hid').checked, av_scan: $('po-av').checked, av_action: $('po-action').value,
      encryption_profile: $('po-profile').value, auto_unlock: $('po-auto').checked,
      unlock_cache_days: Math.max(0, Math.min(90, parseInt($('po-cache').value, 10) || 0)), company_usb_only: $('po-company').checked,
      time_machine: $('po-tm').value, allow_security_keys: $('po-fido').checked, open_kit: $('po-kit').checked, client_updates: $('po-updates').value }) });
    $('po-ok').textContent = `Criteri salvati (${fmtDate(r.issued_unix)}): le postazioni li applicano al prossimo contatto con il server.`;
  } catch (err) { $('po-err').textContent = err.message; }
});

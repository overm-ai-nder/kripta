'use strict';
/* Kripta — interfaccia utente (nessuna dipendenza esterna). Testi: i18n.js + lang/*.xml */

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const errText = (e) => tm(String(e));
/* Mostra un errore; se macOS ha negato l'accesso al disco aggiunge il pulsante per le Impostazioni. */
function setErr(box, e) {
  box.textContent = errText(e);
  if (String(e).includes('⟦err.macos_disk_access')) {
    const b = el('button', 'btn ghost small', t('err.macos_disk_access_open'));
    b.type = 'button'; b.style.marginInlineStart = '8px';
    b.onclick = () => invoke('open_disk_access_settings').catch(() => {});
    box.append(' ', b);
  }
}

const fmtSize = (b) => {
  if (!b) return '—';
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; let v = b;
  while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
  let n = v.toFixed(v >= 100 || i === 0 ? 0 : 1);
  try { n = new Intl.NumberFormat(I18N.code, { maximumFractionDigits: v >= 100 || i === 0 ? 0 : 1 }).format(+n); } catch (_) {}
  // Nelle lingue da destra a sinistra numero e unità restano nell'ordine corretto (isolamento LTR).
  return I18N.dir === 'rtl' ? `\u2066${n} ${u[i]}\u2069` : `${n} ${u[i]}`;
};
const targetName = (t) => (t.label ? `${t.label} — ` : '') + (t.model || t.path);

let status = null;
let setup = null;      // stato di VeraCrypt (installazione / aggiornamenti)
let disks = [];
let unlocked = {};
let selected = null;   // target scelto nel wizard
let dlgTarget = null;  // target dei dialoghi sblocco/recupero/cambio
let encPolicy = null;  // criteri in vigore all'avvio del wizard (profilo, sblocco automatico)
const readonlyUnlocked = new Set(); // unità sbloccate in sola lettura
const isEnterprise = () => !!(status && status.role && status.role.role === 'client' && status.role.mode === 'enterprise');
/* Sblocco automatico aziendale. Con l'apertura fuori dall'azienda consentita (kit) l'utente sceglie
   comunque una password, per aprire l'unità altrove; altrimenti la password è casuale. */
/* Piccola finestra dello sblocco (unità inserita con Kripta nascosto): solo la richiesta della password. */
const MINI = window.__KRIPTA_MINI__ || null;
const autoUnlockOn = () => !!(encPolicy && encPolicy.locked && encPolicy.policy.auto_unlock);
const autoUserPw = () => autoUnlockOn() && !!encPolicy.policy.open_kit;
const autoPw = () => autoUnlockOn() && !autoUserPw();

/* ------------------------------------------------------------- Stato generale */

async function refreshStatus() {
  try { status = await invoke('status'); } catch (e) { status = null; }
  try { setup = await invoke('setup_status'); } catch (e) { setup = null; }
  renderStatus();
  if (window.kriptaSetup) window.kriptaSetup.route(status);
}

function renderStatus() {
  const vc = $('pill-vc'), srv = $('pill-srv');
  const personal = status?.role?.role === 'client' && status?.role?.mode === 'personal';
  const isServer = status?.role?.role === 'server';
  document.body.classList.toggle('personal', !!personal);
  document.body.classList.toggle('server-role', !!isServer);
  document.body.classList.toggle('kit', !!status?.kit_mode);
  vc.className = 'pill ' + (status?.veracrypt.found ? 'ok' : 'bad');
  vc.title = status?.veracrypt.found ? `VeraCrypt ${status.veracrypt.version || status.veracrypt.path}` : t('pill.vc_missing');
  srv.className = 'pill ' + (status?.server_ok ? 'ok' : 'bad');
  srv.title = status?.server_ok ? t('pill.srv_ok') : (errText(status?.server_error || status?.config_error) || t('pill.srv_bad'));
  // Pillola Help Desk solo per il client aziendale; nel ruolo Server nessuna pillola.
  srv.classList.toggle('hidden', !status?.role || personal || isServer);
  vc.classList.toggle('hidden', !!isServer);

  const box = $('alerts'); box.replaceChildren();
  const alert = (kind, text, ...btns) => {
    const a = el('div', 'alert ' + kind); a.append(el('div', 'grow', text));
    for (const b of btns) if (b) a.append(b);
    box.append(a);
  };
  const button = (text, cls, fn) => { const b = el('button', 'btn small ' + cls, text); b.onclick = fn; return b; };
  if (!status) return;
  // Nuova versione di Kripta (anche nel ruolo Server).
  if (status.role && window.kriptaUpdate) window.kriptaUpdate.alerts(alert, button);
  // Dal kit di apertura (computer senza Kripta) servono solo gli avvisi su VeraCrypt.
  if (isServer || (!status.role && !status.kit_mode)) return;
  if (status.device === 'revoked') alert('err', t('alert.device_revoked'));
  if (!status.config_ok && !status.kit_mode) {
    alert('err', t('alert.no_config', errText(status.config_error)),
      button(t('alert.import_config'), 'primary', () => window.kriptaSettings.importConfig()));
  }
  const missing = !status.veracrypt.found || (setup && setup.fuse_needed && !setup.fuse_ok);
  if (missing) {
    const what = !status.veracrypt.found ? t('alert.vc_missing') : t('alert.fuse_missing');
    if (setup && setup.source) {
      alert('err', what + ' ' + t('alert.can_install'), button(t('alert.install_now'), 'primary', () => window.kriptaSettings.install()));
    } else {
      alert('err', what + ' ' + t('alert.contact_helpdesk'));
    }
  } else if (setup && setup.update_available && setup.source) {
    const target = setup.source === 'download' ? setup.latest_version : setup.bundled_version;
    alert('info', t('alert.vc_update', setup.veracrypt.version || '?', target),
      button(t('alert.update_now'), 'primary', () => window.kriptaSettings.install()));
  }
  if (status.config_ok && !status.server_ok && !personal && status.role) alert('warn', t('alert.server_down'));
  if (status.pending > 0) {
    const b = button(t('alert.retry_now'), 'ghost', async () => { b.disabled = true; try { await invoke('retry_pending'); } catch (_) {} refreshStatus(); });
    alert('warn', t('alert.pending', status.pending), b);
  }
  $('btn-start').disabled = !(status.config_ok && status.veracrypt.found);
  window.kriptaCanEncrypt = !!(status.config_ok && status.veracrypt.found && (status.server_ok || personal));
  if (window.kriptaSettings && !$('view-settings').classList.contains('hidden')) window.kriptaSettings.render();
}

async function refreshDevices() {
  try { disks = await invoke('list_devices'); } catch (e) { disks = []; }
  try { unlocked = await invoke('unlocked'); } catch (_) { unlocked = {}; }
  renderKriptaList();
}

/* ------------------------------------------------------------- Home */

function renderKriptaList() {
  const list = $('kripta-list'); list.replaceChildren();
  const items = disks.flatMap((d) => d.targets).filter((t) => t.maybe_kripta || unlocked[t.path]);
  $('kripta-empty').classList.toggle('hidden', items.length > 0);
  for (const tg of items) {
    const isOpen = !!unlocked[tg.path];
    const row = el('div', 'row');
    const icon = el('img', 'icon'); icon.src = 'assets/emblem-256.png';
    const info = el('div', 'info');
    info.append(el('div', 'name', tg.model || tg.path));
    info.append(el('div', 'meta muted small', `${fmtSize(tg.size)} · ${tg.path}` + (isOpen ? ' · ' + t('home.opened_in', unlocked[tg.path]) : '')));
    const tag = el('span', 'tag ' + (isOpen ? 'open' : 'lock'), isOpen ? t('home.unlocked') : t('home.locked'));
    if (isOpen && readonlyUnlocked.has(tg.path)) info.append(el('span', 'tag ro', t('home.readonly')));
    const btns = el('div', 'buttons');
    if (isOpen) {
      const o = el('button', 'btn ghost small', t('common.open')); o.onclick = () => invoke('open_path', { path: unlocked[tg.path] });
      const l = el('button', 'btn primary small', t('home.lock'));
      l.onclick = async () => {
        l.disabled = true;
        try { await invoke('lock', { target: tg.path }); } catch (e) { alert(errText(e)); }
        refreshDevices();
      };
      btns.append(o, l);
    } else {
      const u = el('button', 'btn primary small', t('unlock.go')); u.onclick = () => tryUnlock(tg);
      const c = el('button', 'btn ghost small', t('chg.title')); c.onclick = () => openChange(tg);
      const k = el('button', 'btn ghost small', t('fido.manage')); k.onclick = () => openFido(tg);
      if (status && status.kit_mode) btns.append(u); else btns.append(k, c, u);
    }
    row.append(icon, info, tag, btns);
    list.append(row);
  }
}

/* ------------------------------------------------------------- Wizard */

let step = 1;
function showView(name) {
  for (const v of ['home', 'wizard', 'part', 'settings', 'setup', 'server']) $('view-' + v).classList.toggle('hidden', name !== v);
  window.scrollTo(0, 0);
}
function goStep(n) {
  step = n;
  document.querySelectorAll('.step').forEach((s) => s.classList.toggle('hidden', +s.dataset.step !== n));
  document.querySelectorAll('#view-wizard .stepper li').forEach((li) => {
    const k = +li.dataset.step;
    li.classList.toggle('active', k === n); li.classList.toggle('done', k < n);
  });
  if (n === 2 && !autoPw()) setTimeout(() => $('pw1').focus(), 50);
}

/* Avvia la cifratura con una partizione già scelta (dopo la suddivisione di un disco). */
async function startWizardWith(path) {
  selected = null; $('pw1').value = ''; $('pw2').value = ''; $('confirm-chk').checked = false; $('vol-name').value = 'KRIPTA';
  $('wipe-chk').checked = !!(status && status.full_wipe_default); $('kit-chk').checked = true;
  updatePw(); showView('wizard'); goStep(1); loadEncPolicy();
  await loadDeviceStep();
  const row = [...document.querySelectorAll('.target')].find((r) => r.dataset.path === path);
  if (!row) return; // partizione non ancora rilevata: l'utente la sceglie dall'elenco
  const radio = row.querySelector('input'); radio.checked = true; radio.onchange();
  goStep(2);
}

function startWizard() {
  selected = null; $('pw1').value = ''; $('pw2').value = ''; $('confirm-chk').checked = false; $('vol-name').value = 'KRIPTA';
  $('wipe-chk').checked = !!(status && status.full_wipe_default); $('kit-chk').checked = true;
  updatePw(); showView('wizard'); goStep(1); loadDeviceStep(); loadEncPolicy();
}

/* Profilo e sblocco automatico in vigore: con lo sblocco automatico non si sceglie la password. */
async function loadEncPolicy() {
  encPolicy = window.kriptaProtect ? await window.kriptaProtect.policy() : null;
  const auto = autoPw();
  $('pw-auto').classList.toggle('hidden', !auto);
  $('pw-auto-user').classList.toggle('hidden', !autoUserPw());
  $('pw-block').classList.toggle('hidden', auto);
  document.querySelectorAll('#view-wizard [data-step="2"] > p.muted').forEach((p) => { p.style.display = auto ? 'none' : ''; });
  updatePw();
}

async function loadDeviceStep() {
  const list = $('device-list'); list.replaceChildren(el('p', 'muted', t('wiz.searching')));
  await refreshDevices();
  renderDeviceStep();
}

function renderDeviceStep() {
  const list = $('device-list');
  list.replaceChildren();
  $('device-empty').classList.toggle('hidden', disks.some((d) => d.targets.length));
  // Prima i dispositivi rimovibili.
  const sorted = disks.filter((d) => d.targets.length).sort((a, b) => (b.removable - a.removable));
  for (const d of sorted) {
    const g = el('div', 'disk-group');
    const title = el('div', 'disk-title');
    title.append(el('span', null, `${d.model || d.path}`), el('span', 'muted small', fmtSize(d.size)));
    title.append(el('span', 'tag ' + (d.removable ? 'usb' : ''), d.removable ? (d.bus || t('dev.removable')) : t('dev.internal')));
    g.append(title);
    for (const tg of d.targets) {
      const isKripta = tg.maybe_kripta;
      const row = el('label', 'target'); row.dataset.path = tg.path;
      const radio = el('input'); radio.type = 'radio'; radio.name = 'target';
      const info = el('div', 'info');
      info.append(el('div', 'name', tg.label || (isKripta ? t('dev.no_fs_maybe_encrypted') : t('dev.unnamed'))));
      const meta = [fmtSize(tg.size), tg.filesystem || t('dev.no_fs'), tg.path];
      if (tg.mount_points.length) meta.push(t('dev.mounted_at', tg.mount_points.join(', ')));
      info.append(el('div', 'meta', meta.join(' · ')));
      row.append(radio, info);
      if (isKripta) row.append(el('span', 'tag lock', t('dev.encrypted_q')));
      if (tg.time_machine) {
        // Backup Time Machine: visibile ma mai selezionabile per la cifratura.
        radio.disabled = true; row.classList.add('disabled');
        info.append(el('div', 'meta', t('dev.time_machine_note')));
        row.append(el('span', 'tag tm', t('dev.time_machine')));
        if (selected && selected.path === tg.path) selected = null;
      }
      radio.onchange = () => {
        selected = tg;
        $('vol-name').value = defaultVolName(tg);
        document.querySelectorAll('.target').forEach((x) => x.classList.toggle('selected', x === row));
        $('next-1').disabled = false;
      };
      if (selected && selected.path === tg.path) { radio.checked = true; row.classList.add('selected'); }
      g.append(row);
    }
    list.append(g);
  }
  $('next-1').disabled = !selected;
}

function ruleState(p) {
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(p)).length;
  return { len: p.length >= 12, mix: classes >= 3, ascii: p.length > 0 && /^[\x20-\x7e]*$/.test(p), classes };
}

async function updatePw() {
  if (autoPw()) { $('pw-err').textContent = ''; $('next-2').disabled = false; return; }
  const p = $('pw1').value, q = $('pw2').value;
  const r = ruleState(p);
  document.querySelectorAll('#rules li').forEach((li) => li.classList.toggle('met', !!r[li.dataset.rule]));
  // Stima indicativa della robustezza.
  const score = Math.min(100, (p.length * 4) + r.classes * 10 - (/(.)\1\1/.test(p) ? 15 : 0));
  const bar = $('meter-bar');
  bar.style.width = (p ? Math.max(8, score) : 0) + '%';
  bar.style.background = score < 50 ? 'var(--err)' : score < 75 ? 'var(--warn)' : 'var(--ok)';
  let err = '';
  if (p && q && p !== q) err = t('err.pw_mismatch');
  const serverErr = p ? await invoke('check_password', { password: p }) : 'x';
  $('pw-err').textContent = err;
  $('next-2').disabled = !!serverErr || !q || p !== q;
}

/* Nome dell'unità (etichetta exFAT): al massimo 11 caratteri, senza caratteri riservati. */
function cleanVolName(v) {
  let out = '';
  for (const c of String(v).replace(/[\u0000-\u001f"*/:<>?\\|]/g, '')) {
    if ((out + c).length > 11) break;
    out += c;
  }
  return out;
}
function defaultVolName(tg) {
  const l = (!tg.maybe_kripta && tg.label) ? cleanVolName(tg.label).trim() : '';
  return l || 'KRIPTA';
}
$('vol-name').addEventListener('input', (e) => { const c = cleanVolName(e.target.value); if (c !== e.target.value) e.target.value = c; });
const volName = () => cleanVolName($('vol-name').value).trim() || 'KRIPTA';

function fillSummary() {
  const s = $('summary'); s.replaceChildren();
  const add = (k, v) => { s.append(el('dt', null, k), el('dd', null, v)); };
  add(t('sum.drive'), targetName(selected));
  add(t('sum.path'), selected.path);
  add(t('sum.name'), volName());
  add(t('sum.capacity'), fmtSize(selected.size));
  add(t('sum.content'), selected.filesystem ? `${selected.filesystem}${selected.label ? ' “' + selected.label + '”' : ''}` : t('sum.no_fs'));
  const prof = (encPolicy && encPolicy.policy.encryption_profile) || 'standard';
  add(t('sum.encryption'), t('sum.enc_' + prof));
  if (autoPw()) add(t('sum.unlock'), t('sum.unlock_auto'));
  else if (autoUserPw()) add(t('sum.unlock'), t('sum.unlock_auto_pw'));
  add(t('sum.recovery'), t('sum.recovery_value'));
  $('kit-opt').classList.toggle('hidden', !kitEligible());
}

/* Kit di apertura: consentito (uso personale o criterio aziendale) e chiavetta con la sola
   partizione scelta, abbastanza capiente (Kripta ripartiziona tutta la chiavetta). */
function kitEligible() {
  if (!status || !status.kit_allowed || !selected || autoPw()) return false;
  const d = disks.find((x) => x.targets.some((tg) => tg.path === selected.path));
  return !!d && d.removable && d.size >= 900e6 && d.targets.length === 1;
}

/* Cancellazione sicura completa: facoltativa (proposta dalla configurazione aziendale), interrompibile. */
let fullWipe = false;
function showWipeStop(on) {
  $('wipe-stop').classList.toggle('hidden', !on);
  if (!on) { $('wipe-stop-ask').classList.add('hidden'); $('wipe-stopping').classList.add('hidden'); $('btn-wipe-stop').classList.remove('hidden'); }
}
$('btn-wipe-stop').onclick = () => { $('btn-wipe-stop').classList.add('hidden'); $('wipe-stop-ask').classList.remove('hidden'); };
$('btn-wipe-resume').onclick = () => { $('wipe-stop-ask').classList.add('hidden'); $('btn-wipe-stop').classList.remove('hidden'); };
async function stopWipe(mode) {
  $('wipe-stop-ask').classList.add('hidden'); $('wipe-stopping').classList.remove('hidden');
  try { await invoke('cancel_operation', { mode }); } catch (e) { $('wipe-stopping').textContent = errText(e); }
}
$('btn-wipe-skip').onclick = () => stopWipe('skip');
$('btn-wipe-abort').onclick = () => stopWipe('abort');

const PHASE_ORDER = ['prepare', 'wipe', 'create', 'format', 'recovery', 'escrow'];
function setPhase(phase) {
  const p = phase === 'format' ? 'create' : phase;
  const ws = fullWipe && phase === 'wipe';
  if (ws === $('wipe-stop').classList.contains('hidden')) showWipeStop(ws);
  const idx = PHASE_ORDER.indexOf(phase);
  document.querySelectorAll('#phases li').forEach((li) => {
    const i = PHASE_ORDER.indexOf(li.dataset.phase);
    li.classList.toggle('active', li.dataset.phase === p);
    li.classList.toggle('done', i < idx && li.dataset.phase !== p);
  });
}
function setProgress(pct, detail) {
  $('progress-bar').style.width = pct.toFixed(1) + '%';
  $('progress-pct').textContent = Math.floor(pct) + '%';
  if (detail != null) $('progress-detail').textContent = tm(detail);
}

async function runEncryption() {
  goStep(4);
  $('run-box').classList.remove('hidden'); $('done-box').classList.add('hidden'); $('fail-box').classList.add('hidden');
  fullWipe = $('wipe-chk').checked;
  $('wipe-stopping').textContent = t('wiz.wipe_stopping');
  showWipeStop(false);
  document.querySelector('#phases li[data-phase="wipe"]').textContent = t(fullWipe ? 'wiz.ph_wipe' : 'wiz.ph_wipe_quick');
  setPhase('prepare'); setProgress(0, t('wiz.waiting_auth'));
  const password = autoPw() ? '' : $('pw1').value;
  try {
    const kit = !$('kit-opt').classList.contains('hidden') && $('kit-chk').checked;
    const res = await invoke('encrypt', { target: selected.path, password, fullWipe, kit, label: volName() });
    setPhase('escrow'); setProgress(100, '');
    document.querySelectorAll('#phases li').forEach((li) => li.classList.add('done'));
    showEncryptDone(res);
  } catch (e) {
    $('run-box').classList.add('hidden'); $('fail-box').classList.remove('hidden');
    setErr($('fail-text'), e);
  } finally {
    showWipeStop(false);
    $('pw1').value = ''; $('pw2').value = '';
    refreshStatus(); refreshDevices();
  }
}

function showEncryptDone(res) {
  $('run-box').classList.add('hidden'); $('done-box').classList.remove('hidden');
  $('done-text').textContent = t('wiz.done_text', targetName(selected));
  const esc = $('done-escrow'); esc.replaceChildren();
  const finish = $('done-box').querySelector('[data-action="home"]');
  finish.disabled = false;
  if (res.personal) {
    // Uso personale: la chiave va salvata dall'utente prima di chiudere.
    window.kriptaSetup.renderPersonalKey(esc, res.recovery_key, res.volume_id, targetName(selected), (ok) => { finish.disabled = !ok; });
  } else if (res.escrowed) esc.append(el('div', 'alert okbox', t('wiz.escrow_ok')));
  else esc.append(el('div', 'alert warn', t('wiz.escrow_pending', errText(res.escrow_error))));
  if (res.auto_unlock) esc.append(el('div', 'alert info', t(autoUserPw() ? 'wiz.auto_done_pw' : 'wiz.auto_done')));
  if (res.kit) esc.append(el('div', 'alert info', t('wiz.kit_done')));
  if (res.kit_error) esc.append(el('div', 'alert warn', t('wiz.kit_failed', errText(res.kit_error))));
  if (res.keyfile && res.personal) esc.append(keyfileBox(res.volume_id));
}

/* Uso personale, profilo Massimo: copia del keyfile (serve per aprire l'unità su altri computer). */
function keyfileBox(volumeId) {
  const box = el('div', 'alert warn');
  box.append(el('div', 'grow', t('kf.save_hint')));
  const b = el('button', 'btn ghost small', t('kf.save')); b.type = 'button';
  b.onclick = async () => {
    try {
      const path = await window.__TAURI__.dialog.save({ title: t('kf.save'), defaultPath: `Kripta-keyfile-${String(volumeId).slice(0, 8)}.key` });
      if (!path) return;
      await invoke('export_keyfile', { volumeId: String(volumeId), path });
      b.textContent = t('kf.saved'); b.disabled = true;
    } catch (e) { alert(errText(e)); }
  };
  box.append(b);
  return box;
}

/* Postazione aziendale: prima lo sblocco automatico, poi (se l'unità non lo prevede) la password. */
async function tryUnlock(tg) {
  if (isEnterprise()) {
    try {
      const r = await invoke('auto_unlock', { target: tg.path });
      if (r.readonly) readonlyUnlocked.add(tg.path); else readonlyUnlocked.delete(tg.path);
      refreshDevices();
      return;
    } catch (e) {
      const msg = String(e);
      openUnlock(tg);
      if (!msg.includes('err.auto_unlock_unavailable')) setErr($('unlock-err'), e);
      return;
    }
  }
  openUnlock(tg);
}

/* ------------------------------------------------------------- Dialoghi */

function openUnlock(tg) {
  dlgTarget = tg;
  $('unlock-name').textContent = `${tg.model || t('dev.drive')} · ${fmtSize(tg.size)} · ${tg.path}`;
  $('unlock-pw').value = ''; $('unlock-err').textContent = ''; $('unlock-go').disabled = false;
  $('unlock-kf').value = ''; $('unlock-kf-row').classList.add('hidden');
  $('unlock-fido').classList.add('hidden'); $('unlock-pin').value = ''; $('unlock-fido-st').textContent = '';
  // Chiavette registrate? (solo con il servizio attivo, per non chiedere privilegi a ogni apertura)
  if (status?.service) {
    invoke('probe', { target: tg.path }).then((r) => {
      if (dlgTarget === tg && r.kripta && r.fido_allowed && (r.fido_keys || []).length) $('unlock-fido').classList.remove('hidden');
    }).catch(() => {});
  }
  if (!$('dlg-unlock').open) $('dlg-unlock').showModal();
  setTimeout(() => $('unlock-pw').focus(), 50);
}

$('form-unlock').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const pw = $('unlock-pw').value; if (!pw) return;
  $('unlock-go').disabled = true; $('unlock-err').textContent = '';
  try {
    const r = await invoke('unlock', { target: dlgTarget.path, password: pw, keyfile: $('unlock-kf').value || null });
    if (r.readonly) readonlyUnlocked.add(dlgTarget.path); else readonlyUnlocked.delete(dlgTarget.path);
    if (r.readonly) alert(t('unlock.readonly'));
    $('dlg-unlock').close(); refreshDevices();
  } catch (e) {
    setErr($('unlock-err'), e);
    if (String(e).includes('err.keyfile_needed') && $('unlock-kf-row').classList.contains('hidden')) {
      $('unlock-kf-row').classList.remove('hidden'); $('unlock-err').textContent = '';
    } else if (String(e).includes('err.keyfile_invalid')) $('unlock-kf-row').classList.remove('hidden');
  } finally { $('unlock-pw').value = ''; $('unlock-go').disabled = false; }
});

$('unlock-kf-pick').onclick = async () => {
  const path = await window.__TAURI__.dialog.open({ multiple: false, directory: false, title: t('unlock.kf_pick') });
  if (path) $('unlock-kf').value = path;
};
$('unlock-forgot').onclick = async () => {
  // Finestra piccola: il recupero si apre nella finestra principale.
  if (MINI) { await invoke('mini_forgot', { target: dlgTarget.path }).catch(() => {}); $('dlg-unlock').close(); return; }
  $('dlg-unlock').close(); openRecover(dlgTarget);
};

/* ------------------------------------------------------------- Chiavette di sicurezza (FIDO2) */

// Messaggi di avanzamento della chiavetta ("tocca la chiavetta…") nel dialogo aperto.
let fidoStatusEl = null;
$('unlock-fido-go').onclick = async () => {
  const b = $('unlock-fido-go'); b.disabled = true; $('unlock-go').disabled = true;
  $('unlock-err').textContent = ''; fidoStatusEl = $('unlock-fido-st'); fidoStatusEl.textContent = t('prog.fido_touch');
  try {
    const r = await invoke('fido_unlock', { target: dlgTarget.path, pin: $('unlock-pin').value || null });
    if (r.readonly) readonlyUnlocked.add(dlgTarget.path); else readonlyUnlocked.delete(dlgTarget.path);
    if (r.readonly) alert(t('unlock.readonly'));
    $('dlg-unlock').close(); refreshDevices();
  } catch (e) { setErr($('unlock-err'), e); fidoStatusEl.textContent = ''; }
  finally { $('unlock-pin').value = ''; b.disabled = false; $('unlock-go').disabled = false; fidoStatusEl = null; }
};

function fidoDevText(r) {
  if (!r || !r.count) return t('fido.connected_none');
  if (r.count > 1) return t('fido.connected_many');
  const d = r.detail || r.keys[0] || {};
  const caps = [];
  if (r.detail) {
    if (!d.hmac_secret) caps.push(t('fido.cap_nohmac'));
    else {
      if (d.pin_set) caps.push(t('fido.cap_pin'));
      if (d.builtin_uv) caps.push(t('fido.cap_bio'));
      if (!d.pin_set && !d.builtin_uv) caps.push(t('fido.cap_nouv'));
    }
  }
  return t('fido.connected', d.product || 'FIDO2') + (caps.length ? ' · ' + caps.join(' · ') : '');
}
async function fidoCheckDevice() {
  $('fido-dev').textContent = '…';
  try { $('fido-dev').textContent = fidoDevText(await invoke('fido_devices')); }
  catch (e) { $('fido-dev').textContent = errText(e); }
}
async function fidoRefresh() {
  const list = $('fido-list'); list.replaceChildren();
  let r;
  try { r = await invoke('probe', { target: dlgTarget.path }); } catch (e) { setErr($('fido-err'), e); return; }
  if (!r.kripta) { $('fido-err').textContent = t('rec.not_kripta'); return; }
  $('fido-policy').classList.toggle('hidden', !!r.fido_allowed);
  $('fido-add').classList.toggle('hidden', !r.fido_allowed || r.auto_unlock);
  $('fido-go').classList.toggle('hidden', !r.fido_allowed || r.auto_unlock);
  $('fido-kf-row').classList.toggle('hidden', !(r.keyfile && !r.keyfile_local));
  if (r.auto_unlock) list.append(el('p', 'muted small', t('err.fido_auto_unlock')));
  const keys = r.fido_keys || [];
  if (!keys.length && !r.auto_unlock) list.append(el('p', 'muted small', t('fido.none')));
  for (const k of keys) {
    const row = el('div', 'fido-item');
    const info = el('div', 'info');
    info.append(el('div', 'name', '🔑 ' + (k.label || k.id)), el('div', 'meta muted small', `${k.id} · ${t('fido.added_on', k.created_unix)}`));
    const rm = el('button', 'btn ghost small', t('fido.remove')); rm.type = 'button';
    rm.onclick = async () => {
      if (!confirm(t('fido.remove_confirm', k.label || k.id))) return;
      rm.disabled = true; $('fido-err').textContent = ''; $('fido-ok').textContent = '';
      try { await invoke('fido_remove', { target: dlgTarget.path, id: k.id }); $('fido-ok').textContent = t('fido.removed'); }
      catch (e) { setErr($('fido-err'), e); }
      fidoRefresh();
    };
    row.append(info, rm);
    list.append(row);
  }
}
function openFido(tg) {
  dlgTarget = tg;
  $('fido-name').textContent = `${tg.model || t('dev.drive')} · ${fmtSize(tg.size)} · ${tg.path}`;
  ['fido-pw', 'fido-pin', 'fido-label', 'fido-kf'].forEach((i) => { $(i).value = ''; });
  ['fido-err', 'fido-ok', 'fido-st'].forEach((i) => { $(i).textContent = ''; });
  $('fido-go').disabled = false;
  $('dlg-fido').showModal();
  fidoRefresh(); fidoCheckDevice();
}
$('fido-check').onclick = fidoCheckDevice;
$('fido-kf-pick').onclick = async () => {
  const path = await window.__TAURI__.dialog.open({ multiple: false, directory: false, title: t('unlock.kf_pick') });
  if (path) $('fido-kf').value = path;
};
$('form-fido').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  $('fido-err').textContent = ''; $('fido-ok').textContent = '';
  if (!$('fido-pw').value) { $('fido-err').textContent = t('fido.current_pw'); return; }
  $('fido-go').disabled = true; fidoStatusEl = $('fido-st'); fidoStatusEl.textContent = t('prog.fido_touch');
  try {
    const r = await invoke('fido_enroll', { target: dlgTarget.path, password: $('fido-pw').value, keyfile: $('fido-kf').value || null,
      pin: $('fido-pin').value || null, label: $('fido-label').value });
    $('fido-ok').textContent = t('fido.added', r.label);
    ['fido-pw', 'fido-pin', 'fido-label'].forEach((i) => { $(i).value = ''; });
  } catch (e) {
    setErr($('fido-err'), e);
    if (String(e).includes('err.keyfile_needed')) $('fido-kf-row').classList.remove('hidden');
  } finally { fidoStatusEl.textContent = ''; fidoStatusEl = null; $('fido-go').disabled = false; }
  fidoRefresh();
});

function openRecover(tg) {
  dlgTarget = tg;
  setRich($('rec-step1'), t('rec.step1', status?.hostname || '', `${tg.model || tg.path}, ${fmtSize(tg.size)}`));
  $('rec-id').textContent = '—';
  ['rec-key', 'rec-pw1', 'rec-pw2'].forEach((i) => { $(i).value = ''; });
  $('rec-err').textContent = ''; $('rec-ok').textContent = ''; $('rec-go').disabled = false;
  $('rec-newkey').replaceChildren();
  const close = $('dlg-recover').querySelector('[data-close]'); if (close) close.disabled = false;
  setRecAuto(false);
  $('dlg-recover').showModal();
  // Unità aziendale con sblocco automatico: nessuna nuova password da scegliere.
  if (isEnterprise()) {
    // Con l'apertura fuori dall'azienda consentita l'utente sceglie la nuova password anche qui.
    const pol = window.kriptaProtect ? window.kriptaProtect.policy().catch(() => null) : Promise.resolve(null);
    Promise.all([invoke('probe', { target: tg.path }), pol]).then(([r, p]) => {
      if (r.kripta) $('rec-id').textContent = r.volume_id;
      setRecAuto(!!r.auto_unlock && !(p && p.locked && p.policy.open_kit));
    }).catch(() => {});
  }
}
let recAuto = false;
function setRecAuto(on) {
  recAuto = on;
  $('rec-auto').classList.toggle('hidden', !on);
  $('rec-pw-block').classList.toggle('hidden', on);
}
$('rec-probe').onclick = async () => {
  try { const r = await invoke('probe', { target: dlgTarget.path }); $('rec-id').textContent = r.kripta ? r.volume_id : t('rec.not_kripta'); }
  catch (e) { setErr($('rec-err'), e); }
};
$('rec-key').addEventListener('input', (e) => {
  const d = e.target.value.replace(/\D/g, '').slice(0, 48);
  e.target.value = d.replace(/(\d{6})(?=\d)/g, '$1-');
});
$('form-recover').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  $('rec-err').textContent = ''; $('rec-ok').textContent = '';
  const p1 = $('rec-pw1').value, p2 = $('rec-pw2').value;
  if ($('rec-key').value.replace(/\D/g, '').length !== 48) { $('rec-err').textContent = t('err.recovery_format'); return; }
  if (!recAuto) {
    if (p1 !== p2) { $('rec-err').textContent = t('err.pw_mismatch'); return; }
    const bad = await invoke('check_password', { password: p1 }); if (bad) { $('rec-err').textContent = tm(bad); return; }
  }
  $('rec-go').disabled = true;
  try {
    const r = await invoke('recover', { target: dlgTarget.path, recoveryKey: $('rec-key').value, newPassword: p1 });
    $('rec-key').value = ''; $('rec-pw1').value = ''; $('rec-pw2').value = '';
    if (r.personal) {
      // La chiave usata è stata sostituita: mostrare la nuova, da salvare prima di chiudere.
      $('rec-ok').textContent = t('rec.ok') + ' ' + t('rec.ok_personal');
      const close = $('dlg-recover').querySelector('[data-close]');
      window.kriptaSetup.renderPersonalKey($('rec-newkey'), r.recovery_key, r.volume_id, dlgTarget.model || dlgTarget.path, (ok) => { if (close) close.disabled = !ok; });
    } else {
      $('rec-ok').textContent = (r.auto_unlock && recAuto ? t('rec.ok_auto') : t('rec.ok')) + ' ' + (r.escrowed ? t('rec.ok_escrowed') : t('rec.ok_pending'));
    }
    if (r.fido_cleared) $('rec-ok').textContent += ' ' + t('chg.fido_cleared', r.fido_cleared);
    if (r.keyfile && r.personal) $('rec-newkey').append(keyfileBox(r.volume_id));
  } catch (e) { setErr($('rec-err'), e); $('rec-go').disabled = false; }
  refreshStatus();
});

function openChange(tg) {
  dlgTarget = tg;
  $('chg-name').textContent = `${tg.model || t('dev.drive')} · ${fmtSize(tg.size)} · ${tg.path}`;
  ['chg-old', 'chg-pw1', 'chg-pw2'].forEach((i) => { $(i).value = ''; });
  $('chg-err').textContent = ''; $('chg-ok').textContent = ''; $('chg-go').disabled = false;
  $('dlg-change').showModal();
}
$('form-change').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  $('chg-err').textContent = ''; $('chg-ok').textContent = '';
  const p1 = $('chg-pw1').value, p2 = $('chg-pw2').value;
  if (p1 !== p2) { $('chg-err').textContent = t('err.pw_mismatch'); return; }
  const bad = await invoke('check_password', { password: p1 }); if (bad) { $('chg-err').textContent = tm(bad); return; }
  $('chg-go').disabled = true;
  try {
    const r = await invoke('change_password', { target: dlgTarget.path, oldPassword: $('chg-old').value, newPassword: p1 });
    $('chg-ok').textContent = t('chg.ok') + (r && r.fido_cleared ? ' ' + t('chg.fido_cleared', r.fido_cleared) : '');
    ['chg-old', 'chg-pw1', 'chg-pw2'].forEach((i) => { $(i).value = ''; });
  } catch (e) { setErr($('chg-err'), e); $('chg-go').disabled = false; }
});

document.querySelectorAll('[data-close]').forEach((b) => { b.addEventListener('click', () => b.closest('dialog').close()); });
document.querySelectorAll('[data-eye]').forEach((b) => {
  b.onclick = () => { const i = $(b.dataset.eye); i.type = i.type === 'password' ? 'text' : 'password'; };
});

/* ------------------------------------------------------------- Collegamenti */

$('btn-start').onclick = startWizard;
$('btn-refresh').onclick = loadDeviceStep;
$('btn-refresh-home').onclick = refreshDevices;
$('next-1').onclick = () => goStep(2);
$('next-2').onclick = () => { fillSummary(); $('confirm-chk').checked = false; $('btn-go').disabled = true; goStep(3); };
$('confirm-chk').onchange = (e) => { $('btn-go').disabled = !e.target.checked; };
$('btn-go').onclick = runEncryption;
$('btn-retry').onclick = () => startWizard();
$('pw1').addEventListener('input', updatePw);
$('pw2').addEventListener('input', updatePw);
document.querySelectorAll('[data-action]').forEach((b) => {
  b.addEventListener('click', () => {
    const a = b.dataset.action;
    if (a === 'cancel' || a === 'home') { showView('home'); refreshDevices(); }
    if (a === 'back') goStep(step - 1);
  });
});

listen('op-progress', (ev) => {
  const { phase, pct, detail } = ev.payload;
  if (phase === 'install' || phase === 'download') return; // gestito da settings.js
  if (!$('view-part').classList.contains('hidden')) return; // gestito da partition.js
  if (phase === 'fido') { if (fidoStatusEl) fidoStatusEl.textContent = tm(detail); return; }
  if (step === 4) { setPhase(phase); setProgress(pct, detail); }
});
listen('device-inserted', (ev) => {
  if (MINI) return;
  refreshDevices();
  // Con Kripta nascosto la richiesta compare nella finestra piccola (o lo sblocco è automatico).
  if (!ev.payload.prompt) return;
  // Non interrompere il wizard di cifratura in corso.
  if (!$('view-wizard').classList.contains('hidden') && step === 4) return;
  if (!$('view-part').classList.contains('hidden')) return;
  if (document.querySelector('dialog[open]')) return;
  tryUnlock(ev.payload.target);
});
/* Dalla finestra piccola: recupero o sblocco nella finestra principale. */
const findTarget = (path) => disks.flatMap((d) => d.targets).find((x) => x.path === path) || { path, size: 0 };
listen('open-recover', async (ev) => { if (MINI) return; showView('home'); await refreshDevices(); openRecover(findTarget(ev.payload)); });
listen('open-unlock', async (ev) => { if (MINI) return; showView('home'); await refreshDevices(); openUnlock(findTarget(ev.payload)); });
listen('devices-changed', () => {
  refreshDevices();
  if (!$('view-wizard').classList.contains('hidden') && step === 1) loadDeviceStep();
});
listen('escrow-flushed', () => refreshStatus());
listen('setup-changed', () => refreshStatus());

/* Azioni dal menu dell'icona (barra dei menu / area di notifica). */
async function lockAll() {
  try { unlocked = await invoke('unlocked'); } catch (_) { unlocked = {}; }
  showView('home');
  const paths = Object.keys(unlocked);
  if (!paths.length) { refreshDevices(); return; }
  const failed = [];
  for (const target of paths) {
    try { await invoke('lock', { target }); } catch (e) { failed.push(errText(e)); }
  }
  await refreshDevices();
  if (failed.length) alert(t('home.lock_failed') + '\n' + failed.join('\n'));
}
listen('kit-close-blocked', () => { showView('home'); refreshDevices(); alert(t('kit.close_blocked')); });
listen('tray-action', (ev) => {
  // Non interrompere una cifratura o una suddivisione in corso.
  const busyEnc = !$('view-wizard').classList.contains('hidden') && step === 4;
  const busyPart = !$('view-part').classList.contains('hidden') && window.kriptaPartition && document.querySelector('.pstep[data-pstep="4"]:not(.hidden)');
  if (busyEnc || busyPart) return;
  if (document.querySelector('dialog[open]')) document.querySelectorAll('dialog[open]').forEach((d) => d.close());
  // Dal kit di apertura solo apertura e chiusura delle unità.
  if (status && status.kit_mode && ev.payload !== 'lock_all') { showView('home'); return; }
  if (ev.payload === 'encrypt') { if (!$('btn-start').disabled) startWizard(); else showView('home'); }
  if (ev.payload === 'partition') window.kriptaPartition.start();
  if (ev.payload === 'lock_all') lockAll();
  if (ev.payload === 'settings') window.kriptaSettings.open();
});

/* Ridisegna i testi generati da JavaScript dopo un cambio di lingua. */
function rerenderDynamic() {
  renderStatus();
  renderKriptaList();
  if (!$('view-wizard').classList.contains('hidden') && step === 1) renderDeviceStep();
  if (window.kriptaPartition) window.kriptaPartition.rerender();
}

/* Avvio (dopo il caricamento di tutti gli script): lingua → stato → dispositivi. */
window.addEventListener('DOMContentLoaded', async () => {
  await window.kriptaSettings.initLanguage();
  if (MINI) {
    document.body.classList.add('mini');
    try { status = await invoke('status'); } catch (_) { status = null; }
    await refreshDevices();
    openUnlock(findTarget(MINI.target));
    if (MINI.err) setErr($('unlock-err'), MINI.err);
    $('dlg-unlock').addEventListener('close', () => invoke('close_mini'));
    // La finestra segue l'altezza del dialogo (keyfile, chiavetta di sicurezza, errori).
    const T = window.__TAURI__, LS = (T.dpi || T.window).LogicalSize;
    const fit = () => { const h = Math.ceil($('dlg-unlock').getBoundingClientRect().height); if (h > 0) T.window.getCurrentWindow().setSize(new LS(560, h)).catch(() => {}); };
    new ResizeObserver(fit).observe($('dlg-unlock'));
    return;
  }
  refreshStatus();
  refreshDevices();
  setInterval(refreshStatus, 60000);
});

'use strict';
/* Kripta — primo avvio (ruolo Server / Client personale / Client aziendale), vista del ruolo Server,
   chiave di ripristino personale. Usa le funzioni comuni di app.js ($, el, invoke, t, tm, errText). */

(function () {
  const dialog = window.__TAURI__.dialog;
  const steps = ['su-role', 'su-mode', 'su-personal', 'su-enterprise', 'su-server', 'su-server-done'];
  function stepTo(id) {
    for (const s of steps) $(s).classList.toggle('hidden', s !== id);
    window.scrollTo(0, 0);
  }

  function startSetup() { stepTo('su-role'); showView('setup'); }

  document.querySelectorAll('#view-setup [data-su-back]').forEach((b) => { b.onclick = () => stepTo(b.dataset.suBack); });
  document.querySelectorAll('#view-setup .choice').forEach((b) => {
    b.onclick = () => {
      const p = b.dataset.pick;
      if (p === 'client') stepTo('su-mode');
      if (p === 'server') { $('su-srv-err').textContent = ''; stepTo('su-server'); setTimeout(() => $('ss-host').focus(), 50); }
      if (p === 'personal') { $('su-personal-ok').checked = false; $('su-personal-go').disabled = true; stepTo('su-personal'); }
      if (p === 'enterprise') { $('su-ent-err').textContent = ''; stepTo('su-enterprise'); }
    };
  });

  /* ------------------------------------------------ Client personale */
  $('su-personal-ok').onchange = (e) => { $('su-personal-go').disabled = !e.target.checked; };
  $('su-personal-go').onclick = async () => {
    $('su-personal-go').disabled = true; $('su-personal-err').textContent = '';
    try {
      await invoke('set_role', { role: 'client', mode: 'personal' });
      await refreshStatus();
      showView('home');
    } catch (e) { $('su-personal-err').textContent = errText(e); $('su-personal-go').disabled = false; }
  };

  /* ------------------------------------------------ Client aziendale: file di configurazione */
  async function pickConfigFile() {
    const path = await dialog.open({ multiple: false, directory: false, title: t('su.pick_file'),
      filters: [{ name: 'Kripta', extensions: ['kripta-config', 'json'] }] });
    return typeof path === 'string' ? path : (path && path.path) || null;
  }

  /* Scelta del file → verifica → conferma dell'impronta (dialogo esistente) → importazione. */
  async function importConfigFlow(errBox) {
    const box = $(errBox); if (box) box.textContent = '';
    let path;
    try { path = await pickConfigFile(); } catch (e) { if (box) box.textContent = errText(e); return; }
    if (!path) return;
    try {
      const info = await invoke('inspect_config', { path });
      window.kriptaSettings.showConfigDialog(info, path);
    } catch (e) { if (box) box.textContent = errText(e); else alert(errText(e)); }
  }
  $('su-ent-pick').onclick = () => importConfigFlow('su-ent-err');

  /* ------------------------------------------------ Server: archivio */
  const dbKind = () => document.querySelector('input[name="ss-db"]:checked').value;
  document.querySelectorAll('input[name="ss-db"]').forEach((r) => r.addEventListener('change', () => {
    const k = dbKind();
    $('ss-db-fields').classList.toggle('hidden', k === 'sqlite');
    if (k !== 'sqlite') $('ss-db-port').value = k === 'postgres' ? 5432 : 1433;
    $('ss-db-ok').textContent = '';
  }));
  function storagePayload() {
    const kind = dbKind();
    if (kind === 'sqlite') return null;
    return { kind, path: '', host: $('ss-db-host').value.trim(), port: +$('ss-db-port').value || 0, database: $('ss-db-name').value.trim(),
      user: $('ss-db-user').value.trim(), password: $('ss-db-pw').value, password_file: null, tls: $('ss-db-tls').value, ca_file: null };
  }
  $('ss-db-test').onclick = async () => {
    $('ss-db-ok').textContent = ''; $('su-srv-err').textContent = '';
    $('ss-db-test').disabled = true;
    try { $('ss-db-ok').textContent = t('su.db_test_ok', await invoke('test_storage', { storage: storagePayload() })); }
    catch (e) { $('su-srv-err').textContent = errText(e); }
    $('ss-db-test').disabled = false;
  };

  /* ------------------------------------------------ Server */
  $('su-srv-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const err = $('su-srv-err'); err.textContent = '';
    const p1 = $('ss-pw1').value, p2 = $('ss-pw2').value;
    if (p1.length < 12) { err.textContent = t('su.srv_pw_short'); return; }
    if (p1 !== p2) { err.textContent = t('err.pw_mismatch'); return; }
    const hosts = $('ss-host').value.split(',').map((h) => h.trim()).filter(Boolean);
    if (!hosts.length) { err.textContent = t('su.srv_host_missing'); return; }
    $('su-srv-go').disabled = true; $('su-srv-go').textContent = t('su.srv_working');
    try {
      const r = await invoke('setup_server', { hosts, port: +$('ss-port').value || 443, organization: $('ss-org').value.trim(),
        adminUser: $('ss-admin').value.trim(), adminPassword: p1, storage: storagePayload() });
      $('ss-pw1').value = ''; $('ss-pw2').value = ''; $('ss-db-pw').value = '';
      const dl = $('su-srv-summary'); dl.replaceChildren();
      const add = (k, v) => dl.append(el('dt', null, k), el('dd', 'mono', v));
      add(t('srv.address'), `https://${hosts[0]}:${+$('ss-port').value || 443}/`);
      add(t('srv.fingerprint'), r.fingerprint);
      add(t('srv.signing'), r.signing_fingerprint);
      add(t('srv.config'), r.config_path);
      $('su-srv-backup').textContent = t('su.srv_backup', r.private_key_file);
      stepTo('su-server-done');
    } catch (e) { err.textContent = errText(e); }
    $('su-srv-go').disabled = false; $('su-srv-go').textContent = t('su.srv_go');
  });
  $('su-srv-continue').onclick = async () => { await refreshStatus(); };

  /* ------------------------------------------------ Vista del ruolo Server */
  let serverInfo = null;
  async function refreshServer() {
    try { serverInfo = await invoke('server_status'); } catch (e) { serverInfo = { error: errText(e) }; }
    renderServer();
  }
  function renderServer() {
    const s = serverInfo || {};
    const box = $('srv-alerts'); box.replaceChildren();
    if (s.port == null) { box.append(el('div', 'alert err', tm(s.error || ''))); }
    else if (!s.running) box.append(el('div', 'alert err', t('srv.down', tm(s.error || '')) ));
    else box.append(el('div', 'alert okbox', t('srv.up', s.port)));
    if (s.port != null && !s.service_installed) box.append(el('div', 'alert warn', t('srv.no_service')));
    const dl = $('srv-info'); dl.replaceChildren();
    const add = (k, v, cls) => dl.append(el('dt', null, k), el('dd', cls || null, v));
    if (s.port == null) return;
    add(t('srv.org'), s.organization || '—');
    add(t('srv.address'), `${s.public_host}:${s.port}`);
    for (const l of (s.legacy || [])) add(t('srv.legacy'), t('srv.legacy_until', l.port, fmtDate(l.until_unix)));
    add(t('srv.fingerprint'), s.fingerprint || '—', 'mono');
    add(t('srv.signing'), s.signing_fingerprint || '—', 'mono');
    add(t('srv.config'), s.config_path || '—', 'mono');
    $('srv-console').disabled = !s.running;

    // Archivio e backup (dal file informativo aggiornato dal server).
    const bk = s.backup || {};
    const ba = $('srv-bk-alerts'); ba.replaceChildren();
    const bi = $('srv-bk-info'); bi.replaceChildren();
    const addb = (k, v) => bi.append(el('dt', null, k), el('dd', null, v));
    addb(t('srv.storage'), s.storage || '—');
    if (s.backup) {
      addb(t('srv.bk_dest'), bk.enabled ? bk.destination : t('srv.bk_off'));
      addb(t('srv.bk_last'), bk.last_ok_unix ? fmtDate(bk.last_ok_unix) : t('srv.bk_never'));
      if (bk.enabled && bk.next_unix) addb(t('srv.bk_next'), fmtDate(bk.next_unix));
      if (bk.last_error) ba.append(el('div', 'alert err', t('srv.bk_failed', bk.last_error)));
      else if (bk.enabled && bk.same_disk) ba.append(el('div', 'alert warn', t('srv.bk_same_disk')));
      if (!bk.enabled && !String(s.storage || '').startsWith('SQLite')) ba.append(el('div', 'alert info', t('srv.bk_external')));
    }
  }
  $('srv-console').onclick = () => serverInfo && invoke('open_console', { port: serverInfo.port }).catch((e) => alert(errText(e)));
  $('srv-refresh').onclick = refreshServer;

  /* ------------------------------------------------ Instradamento in base al ruolo */
  let routed = false;
  function route(st) {
    if (!st) return;
    const busy = !$('view-wizard').classList.contains('hidden') || !$('view-part').classList.contains('hidden');
    // Avviato dal kit di apertura di una chiavetta: nessuna configurazione, solo apertura.
    if (st.kit_mode && !st.role) {
      if (!$('view-setup').classList.contains('hidden')) showView('home');
      return 'kit';
    }
    if (!st.role) {
      if ($('view-setup').classList.contains('hidden') && !busy) startSetup();
      return 'setup';
    }
    if (st.role.role === 'server') {
      if ($('view-server').classList.contains('hidden') && $('view-settings').classList.contains('hidden')) { showView('server'); refreshServer(); }
      return 'server';
    }
    if (!$('view-setup').classList.contains('hidden') && $('su-server-done').classList.contains('hidden')) showView('home');
    if (!routed) routed = true;
    return 'client';
  }

  /* ------------------------------------------------ Chiave di ripristino personale */
  /* Mostra la chiave in `container`; `onAck` viene chiamato quando l'utente conferma di averla salvata. */
  function renderPersonalKey(container, key, volumeId, deviceName, onAck) {
    container.replaceChildren();
    const box = el('div', 'keybox');
    box.append(el('strong', null, t('key.title')));
    box.append(el('p', null, t('key.text')));
    box.append(el('code', 'key', key));
    // QR code della chiave: si salva con la fotocamera del telefono (gestore di password, note protette).
    const qr = el('div', 'keyqr hidden');
    invoke('qr_svg', { text: key }).then((svg) => {
      const holder = el('div'); holder.innerHTML = svg; // SVG generato localmente (solo cifre e trattini)
      qr.append(holder, el('p', 'muted small', t('key.qr')));
      qr.classList.remove('hidden');
    }).catch(() => {});
    box.append(qr);
    box.append(el('p', 'muted small', t('key.volume', volumeId)));
    const row = el('div', 'set-row');
    const copy = el('button', 'btn ghost small', t('key.copy'));
    copy.type = 'button';
    copy.onclick = async () => { try { await navigator.clipboard.writeText(key); copy.textContent = t('key.copied'); } catch (_) {} };
    const save = el('button', 'btn ghost small', t('key.save'));
    save.type = 'button';
    save.onclick = async () => {
      try {
        const path = await dialog.save({ title: t('key.save'), defaultPath: `Kripta-chiave-${String(volumeId).slice(0, 8)}.txt`,
          filters: [{ name: 'Text', extensions: ['txt'] }] });
        if (!path) return;
        const text = t('key.file', deviceName, volumeId, key, new Date().toLocaleString(I18N.code)).replace(/\\n/g, '\n');
        await invoke('save_text_file', { path, text });
        save.textContent = t('key.saved');
      } catch (e) { alert(errText(e)); }
    };
    row.append(copy, save);
    box.append(row);
    const ack = el('label', 'check');
    const cb = el('input'); cb.type = 'checkbox';
    ack.append(cb, el('span', null, ' ' + t('key.ack')));
    cb.onchange = () => onAck(cb.checked);
    box.append(ack);
    container.append(box);
    onAck(false);
  }

  window.kriptaSetup = { route, startSetup, refreshServer, renderPersonalKey, importConfigFlow, pickConfigFile };
})();

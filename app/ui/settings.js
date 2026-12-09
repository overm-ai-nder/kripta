'use strict';
/* Kripta — Impostazioni: lingua (file XML), configurazione aziendale firmata, componenti (VeraCrypt). */

(() => {
  let settings = { language: '', update_check: true, autostart: true };
  let cfgInfo = null;
  let pendingPackage = null;   // testo del pacchetto .kripta-config in attesa di conferma
  let installing = false;

  const readFile = (file) => new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result));
    r.onerror = () => reject(r.error);
    r.readAsText(file);
  });
  const clearMsgs = (...ids) => ids.forEach((i) => { $(i).textContent = ''; });

  /* Testi del menu dell'icona e della richiesta di autorizzazione, nella lingua corrente. */
  function pushUiStrings() {
    const keys = ['tray.open', 'tray.encrypt', 'tray.partition', 'tray.lock_all', 'tray.settings', 'tray.quit', 'auth.prompt', 'auth.replace'];
    const strings = {}; for (const k of keys) strings[k] = t(k);
    invoke('set_ui_strings', { strings }).catch(() => {});
  }

  async function reloadCustomLanguages() {
    try { I18N.custom = await invoke('list_languages'); } catch (_) { I18N.custom = []; }
  }

  async function initLanguage() {
    try { settings = await invoke('get_settings'); } catch (_) {}
    await reloadCustomLanguages();
    const code = settings.language && availableLanguages().some((l) => l.code === settings.language) ? settings.language : detectLanguage();
    await loadLanguage(code);
    pushUiStrings();
  }

  async function setLanguage(code) {
    settings.language = code;
    try { await invoke('set_settings', { settings }); } catch (_) {}
    await loadLanguage(code || detectLanguage());
    pushUiStrings();
    rerenderDynamic();
    render();
  }

  /* ------------------------------------------------------------- Lingua */

  function renderLanguages() {
    const sel = $('set-lang'); sel.replaceChildren();
    const auto = el('option', null, t('set.lang_auto')); auto.value = ''; sel.append(auto);
    for (const l of availableLanguages()) {
      const o = el('option', null, l.name === l.english ? l.name : `${l.name} — ${l.english}`);
      o.value = l.code; if (l.code === settings.language) o.selected = true; sel.append(o);
    }
    if (!settings.language) auto.selected = true;

    const list = $('set-lang-list'); list.replaceChildren();
    for (const c of I18N.custom) {
      const row = el('div', 'row');
      const info = el('div', 'info');
      let cov = 100; try { cov = coverage(parseLanguageXml(c.xml).strings); } catch (_) {}
      info.append(el('div', 'name', `${c.name} (${c.code})`));
      info.append(el('div', 'meta muted small', t('set.lang_custom_meta', c.strings, cov) + (I18N.BUILTIN.some((b) => b.code === c.code) ? ' · ' + t('set.lang_replaces') : '')));
      const del = el('button', 'btn ghost small', t('set.lang_remove'));
      del.onclick = async () => {
        clearMsgs('set-lang-err', 'set-lang-ok');
        try {
          await invoke('remove_language', { code: c.code });
          await reloadCustomLanguages();
          if (settings.language === c.code && !I18N.BUILTIN.some((b) => b.code === c.code)) await setLanguage('');
          else await setLanguage(settings.language);
        } catch (e) { $('set-lang-err').textContent = errText(e); }
      };
      row.append(el('span', 'tag usb', 'XML'), info, del);
      list.append(row);
    }
  }

  $('set-lang').onchange = (e) => setLanguage(e.target.value || '');
  $('set-lang-load').onclick = () => { $('set-lang-file').value = ''; $('set-lang-file').click(); };
  $('set-lang-file').onchange = async (e) => {
    clearMsgs('set-lang-err', 'set-lang-ok');
    const f = e.target.files[0]; if (!f) return;
    try {
      const xml = await readFile(f);
      const parsed = parseLanguageXml(xml);   // verifica preliminare (il backend ripete la validazione)
      const info = await invoke('install_language', { xml });
      await reloadCustomLanguages();
      await setLanguage(info.code);
      $('set-lang-ok').textContent = t('set.lang_loaded', info.name, coverage(parsed.strings));
    } catch (err) { $('set-lang-err').textContent = errText(err.message || err); }
  };
  $('set-lang-export').onclick = async () => {
    clearMsgs('set-lang-err', 'set-lang-ok');
    try {
      const p = await invoke('export_language', { code: I18N.code, xml: exportLanguageXml(I18N.code) });
      $('set-lang-ok').textContent = t('set.lang_exported', p);
    } catch (e) { $('set-lang-err').textContent = errText(e); }
  };

  /* ------------------------------------------------------------- Configurazione aziendale */

  async function renderConfig() {
    try { cfgInfo = await invoke('config_info'); } catch (_) { cfgInfo = null; }
    const dl = $('cfg-info'); dl.replaceChildren();
    const add = (k, v) => dl.append(el('dt', null, k), el('dd', null, v));
    if (!cfgInfo || !cfgInfo.installed) {
      add(t('set.cfg_state'), status?.role?.mode === 'personal' ? t('set.cfg_personal') : t('set.cfg_none'));
      $('cfg-import').textContent = t('set.cfg_import');
      return;
    }
    add(t('set.cfg_state'), cfgInfo.signed ? t('set.cfg_signed') : t('set.cfg_manual'));
    if (cfgInfo.organization) add(t('set.cfg_org'), cfgInfo.organization);
    add(t('set.cfg_server'), cfgInfo.server_url);
    if (cfgInfo.server_cert_sha256) add(t('set.cfg_cert'), cfgInfo.server_cert_sha256);
    if (cfgInfo.device_id) {
      const dev = status?.device === 'registered' ? t('set.cfg_dev_registered') : status?.device === 'revoked' ? t('set.cfg_dev_revoked') : t('set.cfg_dev_pending');
      add(t('set.cfg_device'), `${cfgInfo.device_id} · ${dev}`);
    }
    if (cfgInfo.signed) {
      add(t('set.cfg_issued'), fmtDate(cfgInfo.issued_unix));
      add(t('set.cfg_fingerprint'), cfgInfo.fingerprint);
    }
    $('cfg-import').textContent = cfgInfo.signed ? t('set.cfg_update') : t('set.cfg_import');
    $('cfg-replace').classList.toggle('hidden', status?.role?.role === 'server');
  }

  /* Passaggio a un altro server (firmatario diverso): sempre con l'autorizzazione di un amministratore. */
  let replacePath = null, replaceFp = '';
  $('cfg-replace').onclick = async () => {
    clearMsgs('cfg-err', 'cfg-ok');
    let path;
    try {
      path = await window.__TAURI__.dialog.open({ multiple: false, directory: false, filters: [{ name: 'Kripta', extensions: ['kripta-config', 'json'] }] });
    } catch (e) { $('cfg-err').textContent = errText(e); return; }
    if (!path) return;
    let info;
    try { info = await invoke('inspect_config_replace', { path }); } catch (e) { $('cfg-err').textContent = errText(e); return; }
    replacePath = path; replaceFp = info.fingerprint;
    const dl = $('repl-info'); dl.replaceChildren();
    const add = (k, v) => dl.append(el('dt', null, k), el('dd', null, v));
    add(t('repl.current'), [info.current_organization, info.current_server].filter(Boolean).join(' · ') || '—');
    add(t('repl.new'), [info.organization, info.server_url].filter(Boolean).join(' · '));
    if (info.server_cert_sha256) add(t('set.cfg_cert'), info.server_cert_sha256);
    add(t('set.cfg_issued'), fmtDate(info.issued_unix));
    add(t('set.cfg_fingerprint'), info.fingerprint);
    const block = $('repl-block'); block.replaceChildren();
    let blocked = false;
    if (info.trust === 'pinned') { block.append(el('div', 'alert info', t('repl.same'))); blocked = true; }
    else if (info.pending > 0) { block.append(el('div', 'alert warn', tm(`⟦err.replace_pending|${info.pending}⟧`))); blocked = true; }
    $('repl-chk').checked = false; $('repl-chk').disabled = blocked;
    $('repl-go').disabled = true; $('repl-err').textContent = '';
    $('dlg-replace').showModal();
  };
  $('repl-chk').onchange = () => { $('repl-go').disabled = !$('repl-chk').checked; };
  $('form-replace').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!replacePath || !$('repl-chk').checked) return;
    $('repl-go').disabled = true; $('repl-err').textContent = '';
    try {
      const r = await invoke('replace_config', { path: replacePath, fingerprint: replaceFp });
      replacePath = null;
      $('dlg-replace').close();
      const notes = [t('repl.done', r.organization || r.server_url)];
      notes.push(r.deleted ? t('set.cfg_deleted') : t('set.cfg_not_deleted', r.delete_error));
      notes.push(r.enrolled ? t('set.cfg_enrolled') : t('set.cfg_enroll_later', errText(r.enroll_error)));
      $('cfg-ok').textContent = notes.join(' ');
      await refreshStatus();
      renderConfig();
    } catch (e) { $('repl-err').textContent = errText(e); $('repl-go').disabled = false; }
  });

  function importConfig() {
    clearMsgs('cfg-err', 'cfg-ok');
    window.kriptaSetup.importConfigFlow($('view-settings').classList.contains('hidden') ? null : 'cfg-err');
  }
  $('cfg-import').onclick = importConfig;

  /* `path`: file scelto dall'utente; viene cancellato dopo l'importazione riuscita. */
  function showConfigDialog(info, path) {
    pendingPackage = path;
    const dl = $('cfgdlg-info'); dl.replaceChildren();
    const add = (k, v) => dl.append(el('dt', null, k), el('dd', null, v));
    add(t('set.cfg_org'), info.organization || '—');
    add(t('set.cfg_server'), info.server_url);
    if (info.server_cert_sha256) add(t('set.cfg_cert'), info.server_cert_sha256);
    add(t('set.cfg_issued'), fmtDate(info.issued_unix));
    add(t('set.cfg_fingerprint'), info.fingerprint);
    const box = $('cfgdlg-trust'); box.replaceChildren();
    const kind = info.trust === 'new' ? 'warn' : 'okbox';
    box.append(el('div', 'alert ' + kind, t('cfgdlg.trust_' + info.trust)));
    $('cfgdlg-err').textContent = ''; $('cfgdlg-go').disabled = false;
    $('dlg-config').showModal();
  }

  $('form-config').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!pendingPackage) return;
    $('cfgdlg-go').disabled = true; $('cfgdlg-err').textContent = '';
    try {
      const r = await invoke('import_config', { path: pendingPackage });
      pendingPackage = null;
      $('dlg-config').close();
      const notes = [t('set.cfg_done')];
      notes.push(r.deleted ? t('set.cfg_deleted') : t('set.cfg_not_deleted', r.delete_error));
      notes.push(r.enrolled ? t('set.cfg_enrolled') : t('set.cfg_enroll_later', errText(r.enroll_error)));
      $('cfg-ok').textContent = notes.join(' ');
      if ($('view-settings').classList.contains('hidden')) alert(notes.join('\n'));
      await refreshStatus();
      renderConfig();
    } catch (e) { $('cfgdlg-err').textContent = errText(e); $('cfgdlg-go').disabled = false; }
  });

  /* ------------------------------------------------------------- Componenti */

  function renderSetup() {
    const s = setup;
    const dl = $('setup-info'); dl.replaceChildren();
    const add = (k, v) => dl.append(el('dt', null, k), el('dd', null, v));
    if (!s) { add('VeraCrypt', '—'); return; }
    add('VeraCrypt', s.veracrypt.found ? t('set.setup_installed', s.veracrypt.version || '?') : t('set.setup_not_installed'));
    if (s.fuse_needed) add('FUSE-T / macFUSE', s.fuse_ok ? t('set.setup_present') : t('set.setup_not_installed'));
    add(t('set.setup_bundled'), s.bundled_version || t('set.setup_none'));
    let latest = s.latest_version || '—';
    if (s.latest_checked_unix) latest += ' · ' + t('set.setup_checked', fmtDate(s.latest_checked_unix));
    if (s.latest_error) latest = t('set.setup_check_failed', errText(s.latest_error));
    add(t('set.setup_latest'), latest);
    if (!s.targets.length) add(t('set.setup_auto_install'), t('set.setup_unsupported'));
    $('setup-auto').checked = settings.update_check !== false;
    const missing = !s.veracrypt.found || (s.fuse_needed && !s.fuse_ok);
    const go = $('setup-go');
    go.textContent = missing ? t('set.setup_install') : t('set.setup_update');
    go.disabled = installing || !s.source;
    go.title = s.source ? '' : (missing ? t('alert.contact_helpdesk') : t('set.setup_uptodate'));
  }

  /* Avvio automatico all'accesso (icona nella barra dei menu / area di notifica). */
  async function renderStartup() {
    $('startup-auto').checked = settings.autostart !== false;
    let on = null;
    try { on = await invoke('autostart_status'); } catch (_) {}
    $('startup-state').textContent = on == null ? '' : t(on ? 'set.startup_on' : 'set.startup_off');
  }
  $('startup-auto').onchange = async (e) => {
    clearMsgs('startup-err');
    const prev = settings.autostart;
    settings.autostart = e.target.checked;
    try { await invoke('set_settings', { settings }); }
    catch (err) { settings.autostart = prev; e.target.checked = prev !== false; $('startup-err').textContent = errText(err); }
    renderStartup();
  };

  $('setup-auto').onchange = async (e) => {
    settings.update_check = e.target.checked;
    try { await invoke('set_settings', { settings }); } catch (_) {}
  };
  $('setup-check').onclick = async () => {
    clearMsgs('setup-err', 'setup-ok');
    $('setup-check').disabled = true;
    try {
      setup = await invoke('check_updates');
      if (setup.latest_error) $('setup-err').textContent = t('set.setup_check_failed', errText(setup.latest_error));
      else if (setup.update_available) $('setup-ok').textContent = t('alert.vc_update', setup.veracrypt.version || '?', setup.source === 'download' ? setup.latest_version : setup.bundled_version);
      else if (setup.veracrypt.found) $('setup-ok').textContent = t('set.setup_uptodate');
    } catch (e) { $('setup-err').textContent = errText(e); }
    $('setup-check').disabled = false;
    renderStatus();
    renderSetup();
  };

  function setupProgress(pct, detail) {
    $('setup-bar').style.width = Math.max(0, Math.min(100, pct)).toFixed(1) + '%';
    $('setup-pct').textContent = Math.floor(pct) + '%';
    if (detail != null) $('setup-detail').textContent = tm(detail);
  }

  /* Installa i componenti mancanti o aggiorna VeraCrypt (dal pacchetto o scaricando la versione firmata). */
  async function install() {
    if (installing) return;
    try { setup = await invoke('setup_status'); } catch (_) {}
    if (!setup || !setup.source) { alert(t('alert.contact_helpdesk')); return; }
    installing = true;
    const missing = !setup.veracrypt.found || (setup.fuse_needed && !setup.fuse_ok);
    const version = setup.source === 'download' ? setup.latest_version : setup.bundled_version;
    $('setupdlg-title').textContent = missing ? t('setupdlg.title') : t('setupdlg.title_update');
    $('setupdlg-sub').textContent = `VeraCrypt ${version}` + (setup.fuse_needed && !setup.fuse_ok ? ' + FUSE-T' : '') +
      ' · ' + (setup.source === 'download' ? t('setupdlg.from_download') : t('setupdlg.from_bundle'));
    clearMsgs('setupdlg-err', 'setupdlg-ok');
    $('setupdlg-close').disabled = true;
    setupProgress(0, t('wiz.waiting_auth'));
    if (!$('dlg-setup').open) $('dlg-setup').showModal();
    try {
      const r = await invoke('install_veracrypt', { source: setup.source });
      setupProgress(100, '');
      $('setupdlg-ok').textContent = t('setupdlg.done', (r.installed || []).join(', ')) + (r.reboot_required ? ' ' + t('setupdlg.reboot') : '');
    } catch (e) {
      $('setupdlg-err').textContent = errText(e);
    } finally {
      installing = false;
      $('setupdlg-close').disabled = false;
      await refreshStatus();
      renderSetup();
    }
  }
  $('setup-go').onclick = install;
  // Durante l'installazione non si può chiudere la finestra con Esc.
  $('dlg-setup').addEventListener('cancel', (e) => { if (installing) e.preventDefault(); });

  listen('op-progress', (ev) => {
    const { phase, pct, detail } = ev.payload;
    if (phase === 'download') setupProgress(pct * 0.5, detail);
    if (phase === 'install') setupProgress(50 + pct * 0.5, detail);
  });

  /* ------------------------------------------------------------- Disinstallazione */

  let unCheck = null;
  function unUpdate() {
    const ready = unCheck && !(unCheck.unprotected_keyfiles.length || unCheck.pending_escrows);
    $('un-go').disabled = !ready || !$('un-ok').checked || (unCheck.server_data && !$('un-server-ok').checked);
  }
  $('un-open').onclick = async () => {
    unCheck = null;
    clearMsgs('un-err', 'un-done');
    for (const id of ['un-blocked', 'un-ready', 'un-server', 'un-blocked-kf', 'un-blocked-esc']) $(id).classList.add('hidden');
    $('un-checking').classList.remove('hidden');
    $('un-ok').checked = false; $('un-server-ok').checked = false; unUpdate();
    if (!$('dlg-uninstall').open) $('dlg-uninstall').showModal();
    try { unCheck = await invoke('uninstall_check'); } catch (e) { $('un-checking').classList.add('hidden'); $('un-err').textContent = errText(e); return; }
    $('un-checking').classList.add('hidden');
    const kf = unCheck.unprotected_keyfiles.length > 0, esc = unCheck.pending_escrows > 0;
    if (kf || esc) {
      $('un-blocked').classList.remove('hidden');
      $('un-blocked-kf').classList.toggle('hidden', !kf);
      const list = $('un-kf-list'); list.replaceChildren(); list.classList.toggle('hidden', !kf);
      let left = unCheck.unprotected_keyfiles.length;
      for (const vid of unCheck.unprotected_keyfiles) {
        const row = document.createElement('div'); row.className = 'un-kf-row';
        const name = document.createElement('code'); name.textContent = String(vid).slice(0, 8);
        const b = document.createElement('button'); b.type = 'button'; b.className = 'btn ghost small'; b.textContent = t('kf.save');
        b.onclick = async () => {
          try {
            const path = await window.__TAURI__.dialog.save({ title: t('kf.save'), defaultPath: `Kripta-keyfile-${String(vid).slice(0, 8)}.key` });
            if (!path) return;
            await invoke('export_keyfile', { volumeId: String(vid), path });
            b.textContent = t('kf.saved'); b.disabled = true;
            if (--left === 0 && !esc) $('un-open').click();
          } catch (err) { $('un-err').textContent = errText(err); }
        };
        row.append(name, b); list.append(row);
      }
      if (esc) { $('un-blocked-esc').textContent = t('un.blocked_esc', unCheck.pending_escrows); $('un-blocked-esc').classList.remove('hidden'); }
    } else {
      $('un-ready').classList.remove('hidden');
      $('un-server').classList.toggle('hidden', !unCheck.server_data);
    }
    unUpdate();
  };
  $('un-ok').onchange = unUpdate;
  $('un-server-ok').onchange = unUpdate;
  $('form-uninstall').onsubmit = async (e) => {
    e.preventDefault();
    clearMsgs('un-err', 'un-done');
    $('un-go').disabled = true;
    try {
      await invoke('uninstall_start', { deleteServerData: !!(unCheck && unCheck.server_data && $('un-server-ok').checked) });
      $('un-done').textContent = t('un.started');
    } catch (err) { $('un-err').textContent = errText(err); unUpdate(); }
  };

  /* ------------------------------------------------------------- Informazioni */

  function renderAbout() {
    const dl = $('about-info'); dl.replaceChildren();
    const add = (k, v) => dl.append(el('dt', null, k), el('dd', null, v));
    add('Kripta', status?.app_version || '—');
    add(t('set.about_os'), status?.os || '—');
    add(t('set.about_host'), status?.hostname || '—');
    add(t('set.about_lang'), `${availableLanguages().find((l) => l.code === I18N.code)?.name || I18N.code} (${I18N.code})`);
  }

  function render() {
    renderLanguages();
    renderConfig();
    renderSetup();
    renderStartup();
    renderAbout();
  }

  async function open() {
    showView('settings');
    clearMsgs('set-lang-err', 'set-lang-ok', 'cfg-err', 'cfg-ok', 'setup-err', 'setup-ok', 'startup-err');
    render();
  }
  $('btn-settings').onclick = open;

  window.kriptaSettings = { initLanguage, setLanguage, open, render, install, importConfig, showConfigDialog, setupProgress, get settings() { return settings; } };
})();

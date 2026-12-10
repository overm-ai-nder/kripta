'use strict';
/* Kripta — aggiornamenti di Kripta: avviso nella schermata principale e Impostazioni › Aggiornamenti di Kripta. */

(() => {
  let info = null;        // ultimo stato (comando app_update_status)
  let installing = false;
  const clear = (...ids) => ids.forEach((i) => { $(i).textContent = ''; });

  async function refresh(force) {
    try { info = await invoke('app_update_status', { force: !!force, lang: I18N.code }); } catch (_) { return; }
    render();
    if (typeof renderStatus === 'function') renderStatus();
  }

  /* Avvisi nella schermata principale (chiamato da renderStatus in app.js). */
  function alerts(alert, button) {
    const c = info?.check;
    if (!c || info.mode === 'off' && info.locked) return;
    const inst = info.installing || {};
    if (inst.status === 'running') { alert('info', t('upd.running', inst.version)); return; }
    if (inst.status === 'failed') alert('warn', t('upd.failed', inst.version));
    if (!c.available) return;
    if (c.supported) alert('info', t('upd.alert', c.latest), button(t('upd.install_now'), 'primary', () => install()));
    else alert('info', t('upd.alert_manual', c.latest));
  }

  function render() {
    const dl = $('upd-info'); if (!dl) return;
    dl.replaceChildren();
    const add = (k, v) => dl.append(el('dt', null, k), el('dd', null, v));
    const c = info?.check;
    add(t('set.upd_current'), c?.current || '—');
    let latest = c?.latest || '—';
    if (c?.error) latest = t('set.upd_check_failed', tm(c.error));
    else if (c?.checked_unix) latest += ' · ' + t('set.upd_checked', c.checked_unix);
    add(t('set.upd_latest'), latest);
    if (c?.available && c.notes) add(t('set.upd_notes'), c.notes);
    const locked = !!info?.locked, server = !!info?.server;
    $('upd-auto-row').classList.toggle('hidden', locked || server || !!info?.appimage);
    $('upd-auto').checked = info?.mode === 'auto';
    const note = $('upd-note');
    const noteText = locked ? t('set.upd_locked_' + (info.mode || 'notify')) : server ? t('set.upd_server') : (c?.available && !c.supported ? t('set.upd_unsupported') : '');
    note.textContent = noteText; note.classList.toggle('hidden', !noteText);
    const go = $('upd-go');
    const can = !!(c?.available && c.supported && !(locked && info.mode === 'off') && info.installing?.status !== 'running');
    go.classList.toggle('hidden', !can);
    go.disabled = installing;
    if (can) go.textContent = t('set.upd_install', c.latest);
    if (c && !c.error && !c.available && !$('upd-ok').textContent) $('upd-ok').textContent = t('set.upd_uptodate');
  }

  async function install() {
    const c = info?.check;
    if (installing || !c?.available) return;
    if (!confirm(t('upd.confirm', c.latest))) return;
    installing = true;
    clear('upd-err', 'upd-ok');
    render();
    $('upd-ok').textContent = t('upd.downloading', 0);
    try {
      const r = await invoke('app_update_install');
      $('upd-ok').textContent = t('upd.started', r.version);
      alert(t('upd.started', r.version));
    } catch (e) {
      $('upd-ok').textContent = '';
      $('upd-err').textContent = errText(e);
      if ($('view-settings').classList.contains('hidden')) alert(errText(e));
    }
    installing = false;
    refresh(false);
  }

  listen('op-progress', (ev) => {
    if (installing && ev.payload?.phase === 'download') $('upd-ok').textContent = t('upd.downloading', Math.floor(ev.payload.pct));
  });
  listen('policy-changed', () => refresh(false));

  $('upd-check').onclick = async () => {
    clear('upd-err', 'upd-ok');
    $('upd-check').disabled = true;
    await refresh(true);
    if (info?.check?.error) $('upd-err').textContent = t('set.upd_check_failed', tm(info.check.error));
    $('upd-check').disabled = false;
  };
  $('upd-go').onclick = install;
  $('upd-auto').onchange = async (e) => {
    clear('upd-err');
    try { await invoke('app_update_set_auto', { on: e.target.checked }); }
    catch (err) { e.target.checked = !e.target.checked; $('upd-err').textContent = errText(err); }
    refresh(false);
  };
  $('btn-settings').addEventListener('click', () => { clear('upd-ok'); render(); });

  // Primo controllo poco dopo l'avvio, poi ogni 6 ore (il risultato resta in memoria nel backend).
  setTimeout(() => refresh(false), 3000);
  setInterval(() => refresh(false), 6 * 3600 * 1000);

  window.kriptaUpdate = { alerts, render, install, refresh };
})();

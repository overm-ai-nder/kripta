'use strict';
/* Kripta — protezione USB: criteri (Impostazioni) e notifiche del controllo antivirus. */
(function () {
  let prot = null;
  let lastScan = null;

  async function render() {
    try { prot = await invoke('protection_status'); } catch (_) { prot = null; }
    const card = $('set-prot-card');
    const role = status?.role;
    card.classList.toggle('hidden', !prot || !role || role.role === 'server');
    if (!prot) return;
    const p = prot.effective.policy, locked = prot.effective.locked;
    $('prot-locked').classList.toggle('hidden', !locked);
    $('prot-autorun').checked = p.block_autorun; $('prot-hid').checked = p.block_new_hid;
    $('prot-av').checked = p.av_scan; $('prot-action').value = p.av_action;
    for (const id of ['prot-autorun', 'prot-hid', 'prot-av', 'prot-action']) $(id).disabled = locked;
    $('prot-save').classList.toggle('hidden', locked);
    for (const it of prot.items) {
      const elx = $(`prot-${it.id}-st`); if (!elx) continue;
      elx.textContent = t('prot.st_' + it.state, tm(it.detail || ''));
      elx.title = tm(it.detail || '');
      elx.className = 'prot-st ' + (it.state === 'active' ? 'active' : (it.wanted && ['inactive', 'unavailable', 'error'].includes(it.state)) ? 'bad' : '');
    }
    $('prot-engine').textContent = prot.engine ? t('prot.engine', prot.engine) : t(prot.os === 'Windows' ? 'prot.no_engine_win' : 'prot.no_engine');
    // Scrittura solo sulle unità aziendali: solo postazioni aziendali (deciso dal server).
    $('prot-company-row').classList.toggle('hidden', !locked);
    $('prot-company').checked = !!p.company_usb_only;
    renderEnc();
  }

  /* ------------------------------------------------ Profilo di cifratura */
  const PROFILE_FACTS = {
    standard: ['enc.f_aes', 'enc.f_pim0', 'enc.f_fast'],
    elevato: ['enc.f_cascade', 'enc.f_pim1000', 'enc.f_slower'],
    massimo: ['enc.f_cascade', 'enc.f_pim2000', 'enc.f_keyfile', 'enc.f_slower'],
  };
  function renderEnc() {
    const card = $('set-enc-card');
    const role = status?.role;
    card.classList.toggle('hidden', !prot || !role || role.role === 'server');
    if (!prot) return;
    const p = prot.effective.policy, locked = prot.effective.locked;
    $('enc-locked').classList.toggle('hidden', !locked);
    $('enc-profile').disabled = locked;
    $('enc-save').classList.toggle('hidden', locked);
    if (!$('enc-profile').dataset.dirty) $('enc-profile').value = p.encryption_profile || 'standard';
    showFacts();
    const extra = [];
    if (locked) {
      extra.push(t(p.auto_unlock ? 'enc.auto_on' : 'enc.auto_off', p.unlock_cache_days));
      if (status?.secret_store) extra.push(t('enc.store_' + status.secret_store));
    }
    $('enc-desc').textContent = extra.join(' ');
  }
  function showFacts() {
    const ul = $('enc-facts'); ul.replaceChildren();
    for (const k of PROFILE_FACTS[$('enc-profile').value] || []) ul.append(el('li', null, t(k)));
    if ($('enc-profile').value === 'massimo' && !(prot && prot.effective.locked)) ul.append(el('li', null, t('enc.f_keyfile_personal')));
  }
  $('enc-profile').onchange = () => { $('enc-profile').dataset.dirty = '1'; showFacts(); };
  function personalPolicy() {
    return {
      ...(prot ? prot.effective.policy : {}),
      block_autorun: $('prot-autorun').checked, block_new_hid: $('prot-hid').checked, av_scan: $('prot-av').checked, av_action: $('prot-action').value,
      encryption_profile: $('enc-profile').value,
    };
  }
  $('enc-save').onclick = async () => {
    $('enc-err').textContent = ''; $('enc-ok').textContent = ''; $('enc-save').disabled = true;
    try {
      await invoke('set_personal_policy', { policy: personalPolicy() });
      delete $('enc-profile').dataset.dirty;
      $('enc-ok').textContent = t('enc.saved');
    } catch (e) { $('enc-err').textContent = errText(e); }
    $('enc-save').disabled = false;
    render();
  }

  $('prot-save').onclick = async () => {
    $('prot-err').textContent = ''; $('prot-ok').textContent = ''; $('prot-save').disabled = true;
    try {
      await invoke('set_personal_policy', { policy: personalPolicy() });
      $('prot-ok').textContent = t('prot.saved');
    } catch (e) { $('prot-err').textContent = errText(e); }
    $('prot-save').disabled = false;
    render();
  };

  $('btn-settings').addEventListener('click', () => setTimeout(render, 50));
  listen('tray-action', (ev) => { if (ev.payload === 'settings') setTimeout(render, 50); });
  listen('policy-changed', () => { if (!$('view-settings').classList.contains('hidden')) render(); });

  /* ------------------------------------------------ Notifiche del controllo */
  const box = () => $('scan-alerts');
  function alertFor(mount) { return box().querySelector(`[data-mount="${CSS.escape(mount)}"]`); }
  function setAlert(mount, kind, text, buttons) {
    let a = alertFor(mount);
    if (!a) { a = el('div', 'alert'); a.dataset.mount = mount; box().append(a); }
    a.className = 'alert ' + kind; a.replaceChildren(el('div', 'grow', text));
    for (const b of buttons || []) a.append(b);
    return a;
  }
  const btn = (text, cls, fn) => { const b = el('button', 'btn small ' + cls, text); b.type = 'button'; b.onclick = fn; return b; };

  listen('scan-started', (ev) => {
    const { mount, label } = ev.payload;
    setAlert(mount, 'info', t('scan.running', label || mount));
  });

  listen('scan-result', (ev) => {
    const r = ev.payload, rep = r.report, name = r.label || r.mount;
    const meta = t('scan.meta', rep.files_checked, rep.entries_seen, rep.engine || t('scan.heuristics_only')) + (rep.truncated ? ' ' + t('scan.truncated') : '');
    if (rep.threats.length) {
      setAlert(r.mount, 'err', t(r.ejected ? 'scan.threats_ejected' : 'scan.threats', name, rep.threats.length),
        [btn(t('scan.details'), 'ghost', () => showDialog(r))]);
      showDialog(r);
    } else if (rep.warnings.length) {
      setAlert(r.mount, 'warn', t('scan.warnings', name, rep.warnings.length), [btn(t('scan.details'), 'ghost', () => showDialog(r))]);
    } else {
      const a = setAlert(r.mount, 'okbox', t('scan.clean', name) + ' ' + meta + (rep.engine_error ? ' ' + t('scan.engine_error', tm(rep.engine_error)) : ''));
      setTimeout(() => a.remove(), 10000);
    }
  });

  function showDialog(r) {
    lastScan = r;
    const rep = r.report, name = r.label || r.mount;
    $('scan-title').textContent = rep.threats.length ? t('scan.dlg_threats') : t('scan.dlg_warnings');
    $('scan-text').textContent = rep.threats.length
      ? t(r.ejected ? 'scan.dlg_threats_ejected' : 'scan.dlg_threats_text', name)
      : t('scan.dlg_warnings_text', name);
    const ul = $('scan-list'); ul.replaceChildren();
    // Un elemento per file, con tutti i motivi (rilevamento del motore e avvisi).
    const byPath = new Map();
    for (const f of [...rep.threats, ...rep.warnings]) {
      if (!byPath.has(f.path)) byPath.set(f.path, []);
      byPath.get(f.path).push(tm(f.reason));
    }
    for (const [path, reasons] of byPath) {
      const li = el('li'); li.append(el('span', null, path), el('br'), el('small', null, reasons.join(' · '))); ul.append(li);
    }
    $('scan-meta').textContent = t('scan.meta', rep.files_checked, rep.entries_seen, rep.engine || t('scan.heuristics_only'))
      + (rep.engine_error ? ' ' + t('scan.engine_error', tm(rep.engine_error)) : '');
    $('scan-eject').classList.toggle('hidden', !!r.ejected);
    if (!$('dlg-scan').open) $('dlg-scan').showModal();
  }
  $('scan-close').onclick = () => $('dlg-scan').close();
  $('scan-eject').onclick = async () => {
    if (!lastScan) return;
    try { await invoke('eject_path', { path: lastScan.mount }); $('dlg-scan').close(); const a = alertFor(lastScan.mount); if (a) a.remove(); refreshDevices(); }
    catch (e) { alert(errText(e)); }
  };

  /* Criteri in vigore (per il wizard di cifratura). */
  async function policy() {
    try { prot = await invoke('protection_status'); } catch (_) {}
    return prot ? prot.effective : null;
  }
  window.kriptaProtect = { render, showDialog, policy };
})();

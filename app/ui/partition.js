'use strict';
/* Kripta — procedura guidata per suddividere un disco in partizioni. */

(() => {
  const COLORS = ['var(--teal)', 'var(--orange)', 'var(--blue)', 'var(--ink)', 'var(--teal-2)', '#f59a6b', '#4f86d6', '#5f7884'];
  const GB = 1e9;

  let opts = null;        // file system disponibili e limiti (dal backend)
  let pDisks = [];
  let pDisk = null;       // disco scelto
  let parts = [];         // [{label, size, filesystem, encrypt}]
  let pstep = 1;

  const usable = () => Math.max(0, pDisk.size - opts.overhead);
  const scheme = () => ($('p-mbr').checked ? 'mbr' : 'gpt');
  const maxParts = () => (scheme() === 'mbr' ? opts.max_parts_mbr : opts.max_parts_gpt);
  const fsName = (id) => { const f = opts.filesystems.find((x) => x.id === id) || { id, name: id }; const k = 'fs.name.' + f.id; const v = t(k); return v === k ? f.name : v; };
  const fsNote = (f) => (f && f.note ? t(f.note) : '');
  const defaultFs = () => (opts.filesystems.find((f) => f.id === 'exfat') || opts.filesystems[0] || { id: 'exfat' }).id;
  const sanitize = (s, fb) => {
    const r = s.replace(/ /g, '_').toUpperCase().replace(/[^A-Z0-9_-]/g, '').slice(0, 11);
    return r || fb;
  };
  const sizeOf = (i) => {
    if (i < parts.length - 1) return parts[i].size;
    return Math.max(0, usable() - parts.slice(0, -1).reduce((a, p) => a + p.size, 0));
  };
  const roundTo = (b) => Math.floor(b / 1048576) * 1048576;
  const dataLabel = (n) => sanitize(t('part.label_data'), 'DATI') + (n ? `_${n}` : '');

  function goP(n) {
    pstep = n;
    document.querySelectorAll('.pstep').forEach((s) => s.classList.toggle('hidden', +s.dataset.pstep !== n));
    document.querySelectorAll('#view-part .stepper li').forEach((li) => {
      const k = +li.dataset.pstep;
      li.classList.toggle('active', k === n); li.classList.toggle('done', k < n);
    });
  }

  async function start() {
    if (!opts) {
      try { opts = await invoke('partition_options'); } catch (e) { alert(errText(e)); return; }
    }
    pDisk = null; parts = [];
    $('p-mbr').checked = false; $('p-confirm').checked = false;
    showView('part'); goP(1); loadDisks();
  }

  async function loadDisks() {
    const list = $('p-disks');
    list.replaceChildren(el('p', 'muted', t('part.searching')));
    try { pDisks = await invoke('list_devices'); } catch (_) { pDisks = []; }
    renderDisks();
  }

  function renderDisks() {
    const list = $('p-disks');
    list.replaceChildren();
    $('p-disks-empty').classList.toggle('hidden', pDisks.length > 0);
    const sorted = [...pDisks].sort((a, b) => b.removable - a.removable);
    for (const d of sorted) {
      const row = el('label', 'target disk-pick'); row.dataset.path = d.path;
      const radio = el('input'); radio.type = 'radio'; radio.name = 'pdisk';
      const info = el('div', 'info');
      info.append(el('div', 'name', d.model || d.path));
      const cur = d.targets.length
        ? t('part.current', d.targets.map((x) => (x.label || (x.maybe_kripta ? t('part.encrypted_q') : t('part.unnamed'))) + ' ' + fmtSize(x.size)).join(', '))
        : t('part.no_usable');
      info.append(el('div', 'meta', `${fmtSize(d.size)} · ${d.path}`));
      info.append(el('div', 'meta', cur));
      row.append(radio, info, el('span', 'tag ' + (d.removable ? 'usb' : ''), d.removable ? (d.bus || t('dev.removable')) : t('dev.internal')));
      radio.onchange = () => {
        pDisk = d;
        document.querySelectorAll('.disk-pick').forEach((x) => x.classList.toggle('selected', x === row));
        $('p-next-1').disabled = false;
      };
      if (pDisk && pDisk.path === d.path) { radio.checked = true; row.classList.add('selected'); pDisk = d; }
      list.append(row);
    }
    $('p-next-1').disabled = !pDisk;
  }

  function preset(kind) {
    const u = usable();
    const fs = defaultFs();
    const eq = (n, names) => names.slice(0, n).map((label) => ({ label, size: roundTo(u / n), filesystem: fs, encrypt: false }));
    if (kind === 'secure') {
      parts = [
        { label: sanitize(t('part.label_private'), 'PRIVATO'), size: roundTo(u * 0.75), filesystem: fs, encrypt: true },
        { label: sanitize(t('part.label_exchange'), 'SCAMBIO'), size: 0, filesystem: fs, encrypt: false },
      ];
    } else if (kind === 'one') parts = eq(1, [dataLabel()]);
    else if (kind === 'two') parts = eq(2, [dataLabel(1), dataLabel(2)]);
    else parts = eq(3, [dataLabel(1), dataLabel(2), dataLabel(3)]);
    renderParts();
  }

  function validate() {
    if (!parts.length) return t('part.err_none');
    if (parts.length > maxParts()) return t('err.part_max', scheme().toUpperCase(), maxParts());
    if (scheme() === 'mbr' && pDisk.size > 2048 * 1024 ** 3) return t('err.part_mbr_2tb');
    for (let i = 0; i < parts.length; i++) {
      const s = sizeOf(i);
      if (s < opts.min_part) {
        return i === parts.length - 1
          ? t('part.err_no_space_last')
          : t('err.part_too_small', i + 1, Math.round(opts.min_part / 1048576));
      }
      const f = opts.filesystems.find((x) => x.id === (parts[i].encrypt ? 'exfat' : parts[i].filesystem));
      if (!f) return t('part.err_fs', i + 1);
      if (f.max_bytes && s > f.max_bytes) return t('part.err_fs_limit', i + 1, fsName(f.id), fmtSize(f.max_bytes));
    }
    return '';
  }

  function renderBar(box) {
    box.replaceChildren();
    const total = pDisk.size;
    parts.forEach((p, i) => {
      const s = sizeOf(i);
      const seg = el('div', 'seg');
      seg.style.flexGrow = String(Math.max(s, 1)); seg.style.background = COLORS[i % COLORS.length];
      seg.title = `${sanitize(p.label, '—')} · ${fmtSize(s)}`;
      seg.append(el('b', null, sanitize(p.label, p.encrypt ? 'KRIPTA' : 'DATI')), el('span', null, fmtSize(s) + ' · ' + (p.encrypt ? t('part.encrypted') : fsName(p.filesystem))));
      box.append(seg);
    });
    const res = el('div', 'seg reserved'); res.style.flexGrow = String(Math.min(opts.overhead, total)); res.title = t('part.reserved');
    box.append(res);
  }

  function renderParts() {
    const list = $('p-list'); list.replaceChildren();
    parts.forEach((p, i) => {
      const last = i === parts.length - 1;
      const row = el('div', 'prow');
      const sw = el('span', 'swatch'); sw.style.background = COLORS[i % COLORS.length];

      const lab = el('input', 'p-label'); lab.value = p.label; lab.maxLength = 11; lab.placeholder = t('part.name'); lab.spellcheck = false;
      lab.oninput = () => { p.label = lab.value; refresh(); };
      lab.onblur = () => { lab.value = p.label = sanitize(lab.value, p.encrypt ? 'KRIPTA' : 'DATI'); refresh(); };

      const sizeBox = el('div', 'p-size');
      if (last) {
        sizeBox.append(el('b', null, fmtSize(sizeOf(i))), el('span', 'muted small', t('part.remaining')));
      } else {
        const others = parts.slice(0, -1).reduce((a, q, k) => a + (k === i ? 0 : q.size), 0);
        const max = Math.max(opts.min_part, usable() - others - opts.min_part);
        const num = el('input'); num.type = 'number'; num.step = '0.1'; num.min = '0.1';
        num.value = (p.size / GB).toFixed(1);
        const rng = el('input'); rng.type = 'range'; rng.min = String(opts.min_part); rng.max = String(max); rng.step = String(1048576 * 64);
        rng.value = String(p.size);
        num.oninput = () => { p.size = roundTo(Math.max(0, parseFloat(num.value || '0')) * GB); rng.value = String(p.size); refresh(); };
        num.onchange = () => renderParts();
        rng.oninput = () => { p.size = roundTo(+rng.value); num.value = (p.size / GB).toFixed(1); refresh(); };
        rng.onchange = () => renderParts();
        sizeBox.append(el('div', 'p-num'), rng);
        sizeBox.firstChild.append(num, el('span', 'muted', 'GB'));
      }

      const sel = el('select', 'p-fs');
      if (p.encrypt) {
        const o = el('option', null, t('part.encrypted_with_kripta')); sel.append(o); sel.disabled = true;
      } else {
        for (const f of opts.filesystems) {
          const o = el('option', null, fsName(f.id)); o.value = f.id; o.title = fsNote(f); if (f.id === p.filesystem) o.selected = true; sel.append(o);
        }
        sel.onchange = () => { p.filesystem = sel.value; refresh(); };
      }
      const fsWrap = el('div', 'p-fswrap');
      fsWrap.append(sel, el('div', 'muted small p-note', p.encrypt ? t('part.encrypt_after') : fsNote(opts.filesystems.find((f) => f.id === p.filesystem))));

      const enc = el('label', 'check p-enc');
      const cb = el('input'); cb.type = 'checkbox'; cb.checked = p.encrypt;
      cb.onchange = () => { p.encrypt = cb.checked; renderParts(); };
      enc.append(cb, document.createTextNode(t('part.to_encrypt')));

      const del = el('button', 'p-del', '×'); del.title = t('part.remove'); del.disabled = parts.length === 1;
      del.onclick = () => { parts.splice(i, 1); renderParts(); };

      row.append(sw, lab, sizeBox, fsWrap, enc, del);
      list.append(row);
    });
    $('p-add').disabled = parts.length >= maxParts();
    refresh();
  }

  function refresh() {
    renderBar($('p-bar'));
    // aggiorna la dimensione mostrata dell'ultima partizione senza ridisegnare (mantiene il focus)
    const rows = document.querySelectorAll('#p-list .prow');
    const lastB = rows.length && rows[rows.length - 1].querySelector('.p-size b');
    if (lastB) lastB.textContent = fmtSize(sizeOf(parts.length - 1));
    const err = validate();
    $('p-err').textContent = err;
    $('p-next-2').disabled = !!err;
  }

  function addPart() {
    if (parts.length >= maxParts()) return;
    // la nuova partizione diventa l'ultima e prende lo spazio rimanente; la precedente ultima riceve metà del resto
    const restIdx = parts.length - 1;
    if (restIdx >= 0) parts[restIdx].size = roundTo(sizeOf(restIdx) / 2);
    parts.push({ label: dataLabel(parts.length + 1), size: 0, filesystem: defaultFs(), encrypt: false });
    renderParts();
  }

  function fillSummary() {
    const s = $('p-summary'); s.replaceChildren();
    const add = (k, v) => s.append(el('dt', null, k), el('dd', null, v));
    add(t('part.s1'), `${pDisk.model || pDisk.path} (${fmtSize(pDisk.size)})`);
    add(t('sum.path'), pDisk.path);
    add(t('part.scheme'), scheme() === 'mbr' ? t('part.scheme_mbr') : t('part.scheme_gpt'));
    parts.forEach((p, i) => add(t('part.partition_n', i + 1),
      `${sanitize(p.label, p.encrypt ? 'KRIPTA' : 'DATI')} · ${fmtSize(sizeOf(i))} · ${p.encrypt ? t('part.to_encrypt_kripta') : fsName(p.filesystem)}`));
    renderBar($('p-bar-2'));
  }

  function setPhase(phase) {
    const order = ['prepare', 'partition', 'format', 'finish'];
    const idx = order.indexOf(phase);
    document.querySelectorAll('#p-phases li').forEach((li) => {
      const i = order.indexOf(li.dataset.phase);
      li.classList.toggle('active', i === idx); li.classList.toggle('done', i < idx);
    });
  }
  function setProgress(pct, detail) {
    $('p-progress-bar').style.width = pct.toFixed(1) + '%';
    $('p-progress-pct').textContent = Math.floor(pct) + '%';
    if (detail != null) $('p-progress-detail').textContent = tm(detail);
  }

  async function run() {
    goP(4);
    $('p-run').classList.remove('hidden'); $('p-done').classList.add('hidden'); $('p-fail').classList.add('hidden');
    setPhase('prepare'); setProgress(0, t('wiz.waiting_auth'));
    const req = parts.map((p, i) => ({
      label: sanitize(p.label, p.encrypt ? 'KRIPTA' : 'DATI'),
      size: i === parts.length - 1 ? 0 : p.size,
      filesystem: p.encrypt ? 'exfat' : p.filesystem,
      encrypt: p.encrypt,
    }));
    try {
      const res = await invoke('partition', { disk: pDisk.path, expectedSize: pDisk.size, scheme: scheme(), parts: req });
      document.querySelectorAll('#p-phases li').forEach((li) => li.classList.add('done'));
      $('p-run').classList.add('hidden'); $('p-done').classList.remove('hidden');
      renderResult(res.targets || [], req);
    } catch (e) {
      $('p-run').classList.add('hidden'); $('p-fail').classList.remove('hidden');
      $('p-fail-text').textContent = errText(e);
    } finally {
      refreshDevices();
    }
  }

  function renderResult(targets, req) {
    lastResult = [targets, req];
    const box = $('p-result'); box.replaceChildren();
    const used = new Set();
    // Abbina le partizioni create a quelle richieste per etichetta (le partizioni di servizio sono già escluse).
    const match = (r, i) => {
      let k = targets.findIndex((t, j) => !used.has(j) && (t.label || '').toUpperCase() === r.label);
      if (k < 0 && targets[i] && !used.has(i)) k = i;
      if (k >= 0) used.add(k);
      return k >= 0 ? targets[k] : null;
    };
    req.forEach((r, i) => {
      const tg = match(r, i);
      const row = el('div', 'row');
      const sw = el('span', 'swatch big'); sw.style.background = COLORS[i % COLORS.length];
      const info = el('div', 'info');
      info.append(el('div', 'name', r.label));
      info.append(el('div', 'meta muted small', tg ? `${fmtSize(tg.size)} · ${tg.filesystem || fsName(r.filesystem)} · ${tg.path}` : t('part.detecting')));
      const btns = el('div', 'buttons');
      if (r.encrypt) {
        const b = el('button', 'btn primary small', t('part.encrypt_now'));
        b.disabled = !tg || !window.kriptaCanEncrypt;
        if (!window.kriptaCanEncrypt) b.title = t('part.encrypt_unavailable');
        b.onclick = () => startWizardWith(tg.path);
        btns.append(b);
        row.append(sw, info, el('span', 'tag lock', t('part.to_encrypt')), btns);
      } else {
        if (tg && tg.mount_points && tg.mount_points.length) {
          const o = el('button', 'btn ghost small', t('common.open')); o.onclick = () => invoke('open_path', { path: tg.mount_points[0] }); btns.append(o);
        }
        row.append(sw, info, btns);
      }
      box.append(row);
    });
  }

  /* -------------------------------------------------------------- Collegamenti */
  $('btn-part').onclick = start;
  $('p-refresh').onclick = loadDisks;
  $('p-next-1').onclick = () => {
    $('p-disk-name').textContent = `${pDisk.model || pDisk.path} · ${fmtSize(pDisk.size)}`;
    if (!parts.length) preset('secure'); else renderParts();
    goP(2);
  };
  document.querySelectorAll('[data-preset]').forEach((b) => { b.onclick = () => preset(b.dataset.preset); });
  $('p-add').onclick = addPart;
  $('p-mbr').onchange = () => renderParts();
  $('p-next-2').onclick = () => { fillSummary(); $('p-confirm').checked = false; $('p-go').disabled = true; goP(3); };
  $('p-confirm').onchange = (e) => { $('p-go').disabled = !e.target.checked; };
  $('p-go').onclick = run;
  $('p-retry').onclick = () => { goP(2); renderParts(); };
  document.querySelectorAll('[data-paction]').forEach((b) => {
    b.addEventListener('click', () => {
      const a = b.dataset.paction;
      if (a === 'cancel' || a === 'home') { showView('home'); refreshDevices(); }
      if (a === 'back') { goP(pstep - 1); if (pstep === 2) renderParts(); }
    });
  });
  listen('op-progress', (ev) => {
    if ($('view-part').classList.contains('hidden') || pstep !== 4) return;
    const { phase, pct, detail } = ev.payload;
    setPhase(phase); setProgress(pct, detail);
  });
  listen('devices-changed', () => {
    if (!$('view-part').classList.contains('hidden') && pstep === 1) loadDisks();
  });

  let lastResult = null;
  function rerender() {
    if ($('view-part').classList.contains('hidden')) return;
    if (pstep === 1) renderDisks();
    if (pstep === 2) renderParts();
    if (pstep === 3) fillSummary();
    if (pstep === 4 && lastResult) renderResult(...lastResult);
  }

  // Per le schermate del manuale.
  window.kriptaPartition = { start, goP, rerender, renderDisks, preset, loadDisks, renderParts, fillSummary, setPhase, setProgress, renderResult, get state() { return { pDisks, pDisk, parts }; }, set disk(d) { pDisk = d; }, set opts(o) { opts = o; } };
})();

'use strict';
/* Kripta — finto backend Tauri per generare le schermate del manuale e del sito con Chrome headless.
 * Uso: shot.html?lang=<codice>&shot=<nome>  (vedi tools/screenshots/make.py). Non viene incluso nell'app. */

(() => {
  const q = new URLSearchParams(location.search);
  const LANG = q.get('lang') || 'it';
  const SHOT = q.get('shot') || 'home';
  const GB = 1e9;

  const kingston = {
    path: '/dev/disk5s1', disk_path: '/dev/disk5', size: 32 * GB, sector_size: 512, label: '', filesystem: '',
    mount_points: [], removable: true, model: 'Kingston DataTraveler', serial: 'K1', maybe_kripta: true,
  };
  const sandisk = {
    path: '/dev/disk4s1', disk_path: '/dev/disk4', size: 64 * GB - 210e6, sector_size: 512, label: 'DOCUMENTI', filesystem: 'exFAT',
    mount_points: ['/Volumes/DOCUMENTI'], removable: true, model: 'SanDisk Ultra USB 3.0', serial: 'S1', maybe_kripta: false,
  };
  const tmdisk = {
    path: '/dev/disk6s2', disk_path: '/dev/disk6', size: 2000 * GB, sector_size: 512, label: 'Backup Mac', filesystem: 'APFS',
    mount_points: ['/Volumes/Backup Mac'], removable: true, model: 'Samsung T7', serial: 'T7', maybe_kripta: false, time_machine: true, fs_encrypted: true,
  };
  const disks = [
    { path: '/dev/disk4', model: 'SanDisk Ultra USB 3.0', serial: 'S1', size: 64 * GB, removable: true, bus: 'USB', targets: [sandisk] },
    { path: '/dev/disk5', model: 'Kingston DataTraveler', serial: 'K1', size: 32 * GB, removable: true, bus: 'USB', targets: [kingston] },
    { path: '/dev/disk6', model: 'Samsung T7', serial: 'T7', size: 2000 * GB, removable: true, bus: 'USB', targets: [tmdisk] },
  ];

  const firstRun = ['firstrun', 'mode', 'srvsetup'].includes(SHOT);
  const personal = ['personal', 'keydone', 'protect', 'unlockkf', 'unlockfido', 'fido', 'settings-update'].includes(SHOT);
  const fidoShot = ['unlockfido', 'fido'].includes(SHOT);
  const isServer = SHOT === 'server';
  const noConfig = SHOT === 'noconfig' || SHOT === 'setup' || firstRun || personal || isServer;
  const vcMissing = SHOT === 'noconfig' || SHOT === 'setup';
  const offline = SHOT === 'offline';
  const update = SHOT === 'update';
  const status = {
    config_ok: !noConfig,
    config_error: noConfig ? '⟦err.config_missing|/Library/Application Support/Kripta/kripta.toml⟧' : '',
    config_path: '/Library/Application Support/Kripta/kripta.toml',
    server_ok: !noConfig && !offline,
    server_error: offline ? 'error sending request: connection refused' : '',
    veracrypt: vcMissing ? { found: false, path: '', version: '' } : { found: true, path: '/Applications/VeraCrypt.app', version: update ? '1.26.24' : '1.26.31' },
    os: 'macOS', hostname: 'MBP-ROSSI', pending: offline ? 1 : 0, service: fidoShot, app_version: '2.3.0', kit_allowed: true, kit_mode: false,
    role: firstRun ? null : isServer ? { role: 'server', mode: null } : { role: 'client', mode: personal ? 'personal' : 'enterprise' },
    organization: 'ACME S.p.A.', device: noConfig ? '' : 'registered',
  };
  if (personal) { status.config_ok = true; status.config_error = ''; status.server_ok = false; }
  const setup = {
    veracrypt: status.veracrypt, fuse_needed: true, fuse_ok: !vcMissing,
    bundled_version: '1.26.31', latest_version: '1.26.31', latest_checked_unix: 1794500000, latest_error: '',
    update_check: true, update_available: update, source: (vcMissing || update) ? 'bundled' : '', targets: ['macos-fuse-t'],
  };
  const unlocked = SHOT === 'home' ? { '/dev/disk5s1': '/Volumes/Kripta-3f2a9c1e' } : {};
  const opts = {
    filesystems: [
      { id: 'exfat', name: 'exFAT', note: 'fs.note.exfat', max_bytes: 0 },
      { id: 'fat32', name: 'FAT32', note: 'fs.note.fat32', max_bytes: 2048 * 1024 ** 3 },
      { id: 'apfs', name: 'APFS', note: 'fs.note.apfs', max_bytes: 0 },
      { id: 'hfs', name: 'Mac OS esteso (journaled)', note: 'fs.note.hfs', max_bytes: 0 },
    ],
    max_parts_gpt: 8, max_parts_mbr: 4, min_part: 64 * 1048576, overhead: 300 * 1048576,
  };
  const customLangs = [];
  if (SHOT === 'settings-lang') {
    customLangs.push({ code: 'pt-BR', name: 'Português (Brasil)', english_name: 'Portuguese (Brazil)', dir: 'ltr', strings: 346,
      xml: '<kripta-language format="1" code="pt-BR" name="Português (Brasil)" dir="ltr"><string id="home.title">Proteja seus dados</string></kripta-language>' });
  }

  const upAvail = SHOT === 'appupdate' || SHOT === 'settings-update';
  const handlers = {
    status: () => status,
    setup_status: () => setup,
    check_updates: () => setup,
    app_update_status: () => ({
      check: { current: '2.3.0', latest: upAvail ? '2.3.1' : '2.3.0', date: '2026-12-20', available: upAvail, supported: true,
        kind: 'macos-pkg', size: 90000000, checked_unix: 1797300000, error: '',
        notes: upAvail ? ({ it: 'Correzioni e miglioramenti.', en: 'Fixes and improvements.' }[LANG] || 'Fixes and improvements.') : '' },
      mode: personal ? 'notify' : 'notify', locked: !personal && !isServer && !firstRun, server: isServer, appimage: false,
      installing: { version: '', status: '', started_unix: 0 } }),
    list_devices: () => disks,
    unlocked: () => unlocked,
    check_password: ({ password }) => (password.length >= 12 ? null : '⟦err.pw_short⟧'),
    partition_options: () => opts,
    get_settings: () => ({ language: LANG, update_check: true, autostart: true }),
    autostart_status: () => true,
    set_settings: () => null,
    set_ui_strings: () => null,
    list_languages: () => customLangs,
    config_info: () => (noConfig ? { installed: false, signed: false, organization: '', issued_unix: 0, fingerprint: '', server_url: '', path: status.config_path }
      : { installed: true, signed: true, organization: 'ACME S.p.A.', issued_unix: 1794400000, fingerprint: '0124 39FC 1E78 8DB4 C804 B3CF 4284 40DC',
        server_url: 'https://kripta-escrow.acme.local', path: status.config_path }),
    inspect_config: () => ({ organization: 'ACME S.p.A.', issued_unix: 1794400000, fingerprint: '0124 39FC 1E78 8DB4 C804 B3CF 4284 40DC',
      server_url: 'https://kripta-escrow.acme.local', trust: 'new' }),
    server_status: () => ({ organization: 'ACME S.p.A.', public_host: 'kripta.acme.local', port: 443, legacy: [{ port: 8443, until_unix: 1797000000 }],
      tls: true, fingerprint: '78:88:73:AC:D1:5C:67:76:82:B3:19:7F:3B:45:C8:E4:BB:2F:CE:A1:52:74:00:63:7E:32:91:CD:50:9D:76:B9',
      signing_fingerprint: '348E 1CBD 759E 13AF B733 DB51 B151 B623', config_path: '/Library/Application Support/Kripta/Server/kripta-escrow.toml',
      running: true, service_installed: true, storage: 'PostgreSQL kripta@db.acme.local:5432/kripta',
      backup: { enabled: true, destination: 'S3 https://s3.eu-south-1.amazonaws.com/acme-kripta-backup/kripta', same_disk: false, last_ok_unix: 1795660000, last_error: '', next_unix: 1795741200 } }),
    protection_status: () => ({
      effective: { policy: { block_autorun: true, block_new_hid: SHOT !== 'protect', av_scan: true, av_action: SHOT === 'protect' ? 'warn' : 'eject',
          encryption_profile: personal ? 'massimo' : 'elevato', auto_unlock: !personal && SHOT !== 'wiz3', unlock_cache_days: 7, company_usb_only: !personal },
        source: personal ? 'personal' : 'enterprise', issued_unix: 1795600000, locked: !personal },
      items: [{ id: 'autorun', wanted: true, state: 'not_needed', detail: '' }, { id: 'hid', wanted: SHOT !== 'protect', state: 'managed_by_os', detail: '' },
        { id: 'company_usb', wanted: !personal, state: personal ? 'inactive' : 'active', detail: '' }],
      engine: SHOT === 'protect' ? '' : 'ClamAV 1.4.3/28194', os: 'macOS' }),
    probe: () => ({ kripta: true, volume_id: '3f2a9c1e-7b4d-4e8a-9c21-5d6e7f8a9b0c', profile: 'elevato', keyfile: false, keyfile_local: false, company: !personal, auto_unlock: false,
      fido_allowed: true, fido_keys: fidoShot ? [{ id: '9c41e07a', label: 'YubiKey 5C NFC', created_unix: 1795600000 }] : [] }),
    fido_devices: () => ({ count: 1, allowed: true, keys: [{ product: 'Token2 T2F2-Bio' }],
      detail: { product: 'Token2 T2F2-Bio', hmac_secret: true, pin_set: true, builtin_uv: true, biometric: true } }),
    uninstall_check: () => ({ server_data: true, server_organization: 'ACME S.p.A.', unprotected_keyfiles: [], pending_escrows: 0 }),
    qr_svg: () => fetch('/tools/screenshots/qr-sample.svg').then((r) => r.text()),
    auto_unlock: () => { throw '⟦err.auto_unlock_unavailable⟧'; },
    unlock: () => { throw '⟦err.keyfile_needed⟧'; },
    open_path: () => null,
    retry_pending: () => ({ sent: 0, left: 1 }),
    encrypt: () => new Promise(() => {}),
    cancel_operation: () => null,
    inspect_config_replace: () => ({ organization: 'ACME S.p.A.', server_url: 'kripta-nuovo.acme.example:443', server_port: 443,
      server_cert_sha256: '7E:21:C9:04:5B:D8:13:AF:62:90:E7:3C:48:B1:0D:F5:A6:29:84:CE:1B:73:D0:5F:92:E8:36:4A:C1:07:BD:58',
      issued_unix: 1796848068, fingerprint: '5F3A 91C2 7D08 E64B 2A19 C7F0 83DE 4B65', trust: 'other',
      current_organization: 'ACME S.p.A.', current_server: 'helpdesk.acme.example:443', pending: 0 }),
    install_veracrypt: () => new Promise(() => {}),
  };

  const listeners = {};
  window.__TAURI__ = {
    core: {
      invoke: (cmd, args) => {
        const h = handlers[cmd];
        try { return Promise.resolve(h ? h(args || {}) : null); } catch (e) { return Promise.reject(e); }
      },
    },
    dialog: { open: () => Promise.resolve(window.__mockOpen || null), save: () => Promise.resolve(null) },
    event: {
      listen: (name, cb) => { (listeners[name] = listeners[name] || []).push(cb); return Promise.resolve(() => {}); },
    },
  };
  const emit = (name, payload) => (listeners[name] || []).forEach((cb) => cb({ payload }));
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  const $ = (id) => document.getElementById(id);
  const type = (id, v) => { const e = $(id); e.value = v; e.dispatchEvent(new Event('input')); };

  // Scenari: portano l'interfaccia nello stato da fotografare.
  const scenarios = {
    async home() {},
    async offline() {},
    async noconfig() {},
    async update() {},
    async wiz1() { $('btn-start').click(); await wait(300); document.querySelector('.target[data-path="/dev/disk4s1"] input').click(); },
    async wiz2() {
      await scenarios.wiz1(); $('next-1').click(); await wait(100);
      type('pw1', 'Treno-Lago-Verde-47'); type('pw2', 'Treno-Lago-Verde-47'); await wait(200); $('pw1').blur();
    },
    async wiz3() { await scenarios.wiz2(); $('next-2').click(); await wait(100); $('wipe-chk').checked = true; $('confirm-chk').click(); },
    async wiz4() {
      await scenarios.wiz3(); $('btn-go').click(); await wait(100);
      emit('op-progress', { phase: 'wipe', pct: 38.4, detail: '⟦prog.speed|31.6|1130⟧' });
    },
    async wizstop() { await scenarios.wiz4(); $('btn-wipe-stop').click(); },
    async done() {
      await scenarios.wiz3();
      goStep(4); document.querySelectorAll('#phases li').forEach((li) => li.classList.add('done'));
      showEncryptDone({ escrowed: true });
    },
    async part1() { $('btn-part').click(); await wait(300); document.querySelector('.disk-pick[data-path="/dev/disk4"] input').click(); },
    async part2() { await scenarios.part1(); $('p-next-1').click(); await wait(200); },
    async part3() { await scenarios.part2(); $('p-next-2').click(); await wait(100); $('p-confirm').click(); },
    async pdone() {
      await scenarios.part3();
      const P = window.kriptaPartition; P.goP(4);
      document.querySelectorAll('#p-phases li').forEach((li) => li.classList.add('done'));
      $('p-run').classList.add('hidden'); $('p-done').classList.remove('hidden');
      const st = P.state;
      const req = st.parts.map((p) => ({ label: p.label, size: p.size, filesystem: p.filesystem, encrypt: p.encrypt }));
      P.renderResult([
        { path: '/dev/disk4s2', label: req[0].label, size: 47.8 * GB, filesystem: 'exFAT', mount_points: ['/Volumes/' + req[0].label] },
        { path: '/dev/disk4s3', label: req[1].label, size: 15.9 * GB, filesystem: 'exFAT', mount_points: ['/Volumes/' + req[1].label] },
      ], req);
    },
    async unlock() { emit('device-inserted', kingston); await wait(100); },
    async unlockkf() { emit('device-inserted', kingston); await wait(100); $('unlock-pw').value = 'Password-Lunga-2026'; $('unlock-go').click(); await wait(150); },
    async wizauto() { await scenarios.wiz2(); },
    async unlockfido() { emit('device-inserted', kingston); await wait(200); $('unlock-pin').value = '123456'; },
    async fido() { openFido(kingston); await wait(200); $('fido-label').value = 'Token2 Bio'; $('fido-pw').value = 'Password-Lunga-2026'; },
    async recover() { openRecover(kingston); await wait(50); $('rec-probe').click(); await wait(100); type('rec-key', '482913057316940275318462907153824690173548206915'); },
    async change() { openChange(kingston); },
    async settings() { $('btn-settings').click(); },
    async uninstall() {
      $('btn-settings').click(); await wait(200); $('un-open').click(); await wait(200);
      for (const id of ['un-server-ok', 'un-ok']) { $(id).checked = true; $(id).dispatchEvent(new Event('change')); }
    },
    async 'settings-lang'() { $('btn-settings').click(); await wait(200); },
    async cfgimport() {
      $('btn-settings').click(); await wait(200);
      window.kriptaSettings.showConfigDialog(await window.__TAURI__.core.invoke('inspect_config'), '{}');
    },
    async cfgreplace() {
      $('btn-settings').click(); await wait(200);
      window.__mockOpen = '/Users/mario/Downloads/ACME-nuovo.kripta-config';
      $('cfg-replace').click(); await wait(300);
      $('repl-chk').checked = true; $('repl-chk').dispatchEvent(new Event('change'));
    },
    async firstrun() {},
    async 'settings-update'() {
      $('btn-settings').click(); await wait(300);
      for (const id of ['set-lang-card', 'set-cfg-card', 'set-prot-card', 'set-enc-card', 'set-startup-card']) $(id).style.display = 'none';
    },
    async protect() { $('btn-settings').click(); await wait(300); $('set-lang-card').style.display = 'none'; $('set-cfg-card').style.display = 'none'; },
    async 'protect-ent'() { $('btn-settings').click(); await wait(300); $('set-lang-card').style.display = 'none'; $('set-cfg-card').style.display = 'none'; },
    async scanthreat() {
      emit('scan-result', { mount: '/Volumes/DOCUMENTI', label: 'DOCUMENTI — SanDisk Ultra USB 3.0', ejected: true, action: 'eject', trigger: 'insert',
        report: { root: '/Volumes/DOCUMENTI', engine: 'ClamAV 1.4.3/28194', engine_error: '', entries_seen: 1834, files_checked: 12, truncated: false, duration_ms: 2400,
          threats: [{ path: '/Volumes/DOCUMENTI/Fatture/fattura_novembre.pdf.exe', reason: 'Win.Trojan.Agent-1234567' }],
          warnings: [{ path: '/Volumes/DOCUMENTI/autorun.inf', reason: '⟦scan.w_autorun⟧' }, { path: '/Volumes/DOCUMENTI/Fatture/fattura_novembre.pdf.exe', reason: '⟦scan.w_double_ext⟧' }] } });
    },
    async mode() { document.querySelector('.choice[data-pick="client"]').click(); },
    async personal() { document.querySelector('.choice[data-pick="client"]').click(); await wait(50); document.querySelector('.choice[data-pick="personal"]').click(); showView('setup'); $('su-personal-ok').click(); },
    async srvsetup() { document.querySelector('.choice[data-pick="server"]').click(); type('ss-host', 'kripta.acme.local, 10.0.0.5'); type('ss-org', 'ACME S.p.A.'); const r = document.querySelector('input[name="ss-db"][value="postgres"]'); r.checked = true; r.dispatchEvent(new Event('change')); type('ss-db-host', 'db.acme.local'); type('ss-db-user', 'kripta'); },
    async server() {},
    async keydone() {
      await scenarios.wiz3();
      goStep(4); document.querySelectorAll('#phases li').forEach((li) => li.classList.add('done'));
      showEncryptDone({ personal: true, keyfile: true, recovery_key: '482913-057316-940275-318462-907153-824690-173548-206915', volume_id: '3f2a9c1e-7b4d-4e8a-9c21-5d6e7f8a9b0c' });
    },
    async setup() {
      window.kriptaSettings.install(); await wait(200);
      emit('op-progress', { phase: 'install', pct: 30, detail: '⟦prog.verify_installer⟧' });
    },
  };

  window.addEventListener('DOMContentLoaded', () => {
    // Le animazioni CSS non avanzano nel tempo virtuale di Chrome headless.
    const st = document.createElement('style'); st.textContent = '*{transition:none!important}'; document.head.append(st);
    setTimeout(async () => {
      await (scenarios[SHOT] || scenarios.home)();
      // Nessun cursore lampeggiante o focus nelle schermate.
      await wait(200);
      if (!['wiz2'].includes(SHOT) && document.activeElement && !document.querySelector('dialog[open]')) document.activeElement.blur();
      document.body.dataset.ready = '1';
    }, 600);
  });
})();

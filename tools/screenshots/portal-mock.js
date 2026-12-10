'use strict';
/* Kripta — finto backend per le schermate della console del server (Chrome headless).
 * Uso: portal-shot.html?tab=<scheda>  — vedi tools/screenshots/portal.py */
(() => {
  const TAB = new URLSearchParams(location.search).get('tab') || 'keys';
  const now = Math.floor(Date.now() / 1000);
  const qr = Array.from({ length: 33 }, (_, y) => Array.from({ length: 33 }, (_, x) => ((x * 7 + y * 13 + x * y) % 5 === 0) || (x < 7 && y < 7) || (x > 25 && y < 7) || (x < 7 && y > 25)));
  const routes = {
    'GET /helpdesk/api/me': { user: 'admin', role: 'admin' },
    'GET /helpdesk/api/escrows': [],
    'GET /helpdesk/api/policy': { policy: { block_autorun: true, block_new_hid: true, av_scan: true, av_action: 'eject', encryption_profile: 'elevato', auto_unlock: true, unlock_cache_days: 7, company_usb_only: true }, issued_unix: now - 86400 },
    'GET /helpdesk/api/devices': [
      { id: '3f2a9c1e-7b4d-4e8a-9c21-5d6e7f8a9b0c', hostname: 'PC-ROSSI', os: 'Windows', username: 'm.rossi', token_id: 1, token_name: 'Amministrazione',
        enrolled_unix: now - 86400 * 9, last_seen_unix: now - 3600, last_ip: '10.0.4.21', revoked: false, revoked_by: '' },
    ],
    'GET /helpdesk/api/tokens': [{ id: 1, name: 'Amministrazione', created_unix: now - 86400 * 10, created_by: 'admin', expires_unix: now + 86400 * 20, max_uses: 25, uses: 7, revoked: false }],
    'GET /helpdesk/api/server': { organization: 'ACME S.p.A.', public_host: 'kripta.acme.local', port: 443, legacy: [], tls: true,
      fingerprint: '78:88:73:AC:D1:5C:67:76:82:B3:19:7F:3B:45:C8:E4:BB:2F:CE:A1:52:74:00:63:7E:32:91:CD:50:9D:76:B9', signing_fingerprint: '348E 1CBD 759E 13AF B733 DB51 B151 B623', can_issue_config: true },
    'GET /helpdesk/api/update': { check: { current: '2.2.4', latest: '2.2.5', date: '2026-12-20', notes: 'Correzioni e miglioramenti.', available: true, supported: true,
      kind: 'server-deb-arm64', size: 4400000, checked_unix: now - 3600, error: '' }, auto_install: true, hour: 3, installing: { version: '', status: '', started_unix: 0 } },
    'GET /helpdesk/api/backup': {
      backup: { enabled: true, time: '02:00', destination: 's3', folder: '/Library/Application Support/Kripta/Server/backups', keep_daily: 7, keep_weekly: 4, keep_monthly: 12,
        s3: { endpoint: 'https://s3.eu-south-1.amazonaws.com', region: 'eu-south-1', bucket: 'acme-kripta-backup', prefix: 'kripta/', access_key: 'AKIAEXAMPLE', secret_key: '', path_style: false },
        sftp: { host: '', port: 22, user: '', path: '', key_file: '' } },
      alerts: { enabled: true, smtp_host: 'smtp.acme.local', smtp_port: 587, security: 'starttls', user: 'kripta', password: '', from: 'kripta@acme.it', to: ['it@acme.it'], notify_success: false },
      has_s3_secret: true, has_smtp_password: true, ssh_public_key: '',
      status: { enabled: true, destination: 'S3 https://s3.eu-south-1.amazonaws.com/acme-kripta-backup/kripta', same_disk: false, last_ok_unix: now - 30000, last_unix: now - 30000, last_error: '', next_unix: now + 56000 },
      storage: 'SQLite integrato (/Library/Application Support/Kripta/Server/kripta-escrow.db)', storage_kind: 'sqlite',
      runs: [
        { id: 3, started_unix: now - 30000, finished_unix: now - 29998, ok: true, trigger: 'pianificato', destination: 'S3 …/acme-kripta-backup/kripta', file: 'kripta-backup-20261126-010000.kbk', size: 48211, records: 1240, error: '' },
        { id: 2, started_unix: now - 116400, finished_unix: now - 116398, ok: false, trigger: 'pianificato', destination: 'S3 …', file: '', size: 0, records: 0, error: 'connessione a S3: tempo scaduto' },
        { id: 1, started_unix: now - 120000, finished_unix: now - 119998, ok: true, trigger: 'manuale (admin)', destination: 'cartella …/backups', file: 'kripta-backup-20261125-000000.kbk', size: 47002, records: 1201, error: '' },
      ] },
    'POST /helpdesk/api/custody': { organization: 'ACME S.p.A.', created: '2026-11-26 10:00 UTC', key_id: 'AE3BB7EA', public_key: 'x', threshold: 2, total: 3,
      sheets: [1, 2, 3].map((i) => ({ index: i, threshold: 2, total: 3, key_id: 'AE3BB7EA', grouped: 'K7QD 2MXA 9PLR TT4C W8ZE HJ3N 6YQF B2KS VM5R CXUA 7DPE GN4H L9TW', checksum: 'A41F09C2',
        code: `KRIPTA-SHARE-1-2-3-${i}-AE3BB7EA-K7QD2MXA9PLRTT4CW8ZEHJ3N6YQFB2KSVM5RCXUA7DPEGN4HL9TW-A41F09C2`, qr })) },
  };
  window.fetch = async (url, opts = {}) => {
    const path = String(url).split('?')[0];
    const key = `${(opts.method || 'GET').toUpperCase()} ${path}`;
    const body = routes[key];
    return { ok: body !== undefined, status: body !== undefined ? 200 : 404, json: async () => body ?? { error: 'non simulato: ' + key } };
  };
  window.addEventListener('error', (e) => console.log('JSERROR ' + e.message));
  window.addEventListener('unhandledrejection', (e) => console.log('JSERROR ' + (e.reason && e.reason.message)));
  window.addEventListener('load', () => setTimeout(async () => {
    document.querySelector(`.tab[data-tab="${TAB}"]`)?.click();
    if (TAB === 'custody') { await new Promise((r) => setTimeout(r, 200)); document.getElementById('cu-pw').value = 'x'; document.getElementById('cu-form').requestSubmit(); }
    console.log('READY ' + TAB);
  }, 400));
})();

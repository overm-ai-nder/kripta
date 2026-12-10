#!/usr/bin/env python3
"""Schermate della console di Kripta Server con un backend finto (portal-mock.js), Chrome headless.
    python3 tools/screenshots/portal.py [scheda …]     → docs/manuale/img/console/<scheda>.png
Segnala gli errori JavaScript trovati (righe JSERROR)."""
import functools, http.server, os, subprocess, sys, tempfile, threading
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
CHROME = os.environ.get('CHROME', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
TABS = {'policy': 1400, 'devices': 900, 'tokens': 700, 'server': 1500, 'backup': 2100, 'custody': 1900}
portal = os.path.join(ROOT, 'crates/kripta-escrow/portal')
src = open(os.path.join(portal, 'index.html'), encoding='utf-8').read()
page = (src.replace('href="/portal.css"', 'href="/crates/kripta-escrow/portal/portal.css"')
           .replace('src="/portal.js"', 'src="/crates/kripta-escrow/portal/portal.js"')
           .replace('href="/emblem.png"', 'href="/app/ui/assets/emblem.png"').replace('src="/emblem.png"', 'src="/app/ui/assets/emblem.png"')
           .replace('<head>', '<head>\n<script src="/tools/screenshots/portal-mock.js"></script>', 1))
open(os.path.join(ROOT, 'tools/screenshots/portal-shot.html'), 'w', encoding='utf-8').write(page)
class Q(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), functools.partial(Q, directory=ROOT))
threading.Thread(target=httpd.serve_forever, daemon=True).start()
out = os.path.join(ROOT, 'docs/manuale/img/console'); os.makedirs(out, exist_ok=True)
bad = 0
for tab in (sys.argv[1:] or list(TABS)):
    prof = tempfile.mkdtemp(prefix='kripta-portal-')
    r = subprocess.run([CHROME, '--headless=new', '--disable-gpu', '--hide-scrollbars', f'--user-data-dir={prof}', '--force-device-scale-factor=2',
                        f'--window-size=1200,{TABS[tab]}', '--virtual-time-budget=4000', '--enable-logging=stderr', '--v=0',
                        f'--screenshot={out}/{tab}.png', f'http://127.0.0.1:{httpd.server_port}/tools/screenshots/portal-shot.html?tab={tab}'],
                       capture_output=True, text=True, timeout=90)
    errs = [l for l in r.stderr.splitlines() if 'JSERROR' in l]
    bad += len(errs)
    print(tab, 'OK' if not errs else errs)
sys.exit(1 if bad else 0)

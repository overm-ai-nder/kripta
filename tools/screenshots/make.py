#!/usr/bin/env python3
"""Genera le schermate dell'interfaccia di Kripta in tutte le lingue con Chrome headless.

    python3 tools/screenshots/make.py                 # tutte le lingue e tutte le schermate
    python3 tools/screenshots/make.py it en -s home   # solo alcune

Le immagini vanno in docs/manuale/img/<lingua>/<schermata>.png (980x760 a 2x, come la finestra dell'app).
L'interfaccia reale (app/ui) viene caricata con un backend finto (mock.js): nessun disco viene toccato.
"""
import argparse
import concurrent.futures as cf
import functools
import http.server
import os
import shutil
import subprocess
import tempfile
import threading

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
CHROME = os.environ.get('CHROME', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
LANGS = ['it', 'en', 'fr', 'es', 'de', 'ru', 'ar', 'zh', 'ja']
SHOTS = {  # nome: altezza della finestra
    'home': 760, 'offline': 760, 'noconfig': 760, 'update': 760, 'setup': 760,
    'wiz1': 760, 'wiz2': 760, 'wiz3': 940, 'wiz4': 760, 'wizstop': 760, 'done': 760,
    'part1': 760, 'part2': 760, 'part3': 760, 'pdone': 760,
    'unlock': 760, 'recover': 860, 'change': 760,
    'settings': 1560, 'appupdate': 760, 'settings-update': 900, 'settings-lang': 760, 'cfgimport': 760,
    'firstrun': 760, 'mode': 760, 'personal': 760, 'srvsetup': 1250, 'server': 1150, 'protect': 1350, 'protect-ent': 1350, 'scanthreat': 760, 'keydone': 1000, 'wizauto': 760, 'unlockkf': 760, 'unlockfido': 760, 'fido': 1000, 'uninstall': 900, 'cfgreplace': 900,
}


def build_page():
    src = open(os.path.join(ROOT, 'app/ui/index.html'), encoding='utf-8').read()
    page = src.replace('<head>', '<head>\n<base href="/app/ui/">\n<script src="/tools/screenshots/mock.js"></script>', 1)
    out = os.path.join(ROOT, 'tools/screenshots/shot.html')
    open(out, 'w', encoding='utf-8').write(page)


def serve():
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass
    handler = functools.partial(Quiet, directory=ROOT)
    httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def shoot(port, lang, shot, attempts=3):
    # Chrome headless a volte termina in modo anomalo con molti processi in parallelo: si riprova.
    for i in range(attempts):
        try:
            return shoot_once(port, lang, shot)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            if i == attempts - 1:
                raise


def shoot_once(port, lang, shot):
    out_dir = os.path.join(ROOT, 'docs/manuale/img', lang)
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, f'{shot}.png')
    profile = tempfile.mkdtemp(prefix='kripta-shot-')
    try:
        subprocess.run([
            CHROME, '--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run', '--no-default-browser-check',
            f'--user-data-dir={profile}', '--force-device-scale-factor=2', f'--window-size=980,{SHOTS[shot]}',
            '--virtual-time-budget=6000', f'--lang={lang}', f'--screenshot={out}',
            f'http://127.0.0.1:{port}/tools/screenshots/shot.html?lang={lang}&shot={shot}',
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90)
    finally:
        shutil.rmtree(profile, ignore_errors=True)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('langs', nargs='*', default=LANGS)
    ap.add_argument('-s', '--shots', nargs='*', default=list(SHOTS))
    a = ap.parse_args()
    build_page()
    httpd = serve()
    port = httpd.server_address[1]
    jobs = [(l, s) for l in a.langs for s in a.shots]
    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        for f in cf.as_completed([ex.submit(shoot, port, l, s) for l, s in jobs]):
            print(os.path.relpath(f.result(), ROOT))
    httpd.shutdown()


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Scarica gli installer di VeraCrypt (e FUSE-T per macOS) da includere nel pacchetto di Kripta.

    python3 scripts/fetch-veracrypt.py                # tutte le piattaforme, ultima versione
    python3 scripts/fetch-veracrypt.py macos windows  # solo alcune
    python3 scripts/fetch-veracrypt.py --version 1.26.31

Risultato: app/src-tauri/resources/veracrypt/<windows|macos|linux>/ con gli installer, la lista
SHA-256 ufficiale con la sua firma OpenPGP (.sig) e manifest.json. I file tauri.<os>.conf.json
includono la cartella della piattaforma nel pacchetto (risorsa "veracrypt/").

Lo script controlla l'hash di ogni file rispetto alla lista ufficiale; la firma OpenPGP della lista
(chiave IDRIX incorporata in Kripta) viene verificata da Kripta stesso prima di ogni installazione,
quindi un file alterato non verrebbe mai installato.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
OUT = os.path.join(ROOT, 'app/src-tauri/resources/veracrypt')
API = 'https://api.github.com/repos/veracrypt/VeraCrypt/releases'
FUSE_T_API = 'https://api.github.com/repos/macos-fuse-t/fuse-t/releases/latest'
UA = {'User-Agent': 'Kripta-build', 'Accept': 'application/vnd.github+json'}

TARGETS = {
    'windows': ['windows-x64', 'windows-arm64'],
    'macos': ['macos-fuse-t', 'macos-macfuse'],
    # Le distribuzioni più diffuse; per le altre Kripta scarica il pacchetto verificato al momento.
    'linux': ['Ubuntu-24.04-amd64', 'Ubuntu-22.04-amd64', 'Debian-12-amd64', 'Debian-13-amd64', 'Fedora-44-x86_64'],
}


def asset_name(v, t):
    return {
        'windows-x64': f'VeraCrypt_Setup_x64_{v}.msi',
        'windows-arm64': f'VeraCrypt_Setup_arm64_{v}.msi',
        'macos-fuse-t': f'VeraCrypt_FUSE-T_{v}.dmg',
        'macos-macfuse': f'VeraCrypt_{v}.dmg',
    }.get(t) or f'veracrypt-{v}-{t}.' + ('deb' if t.endswith(('amd64', 'arm64')) else 'rpm')


def get_json(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30) as r:
        return json.load(r)


def download(url, dst):
    if os.path.exists(dst):
        return
    print('  scarico', os.path.basename(dst))
    tmp = dst + '.part'
    with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': UA['User-Agent']}), timeout=120) as r, open(tmp, 'wb') as f:
        shutil.copyfileobj(r, f, 1 << 20)
    os.replace(tmp, dst)


def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def parse_sums(text):
    out = {}
    for line in text.lstrip('﻿').splitlines():
        parts = line.strip().lstrip('﻿').split(None, 1)
        if len(parts) == 2 and len(parts[0]) == 64:
            out[parts[1].strip().lstrip('*').replace(' ', '.')] = parts[0].lower()
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('platforms', nargs='*', default=list(TARGETS))
    ap.add_argument('--version', help='versione di VeraCrypt (predefinita: ultima pubblicata)')
    a = ap.parse_args()

    rel = get_json(f'{API}/tags/VeraCrypt_{a.version}' if a.version else f'{API}/latest')
    version = rel['tag_name'].split('_', 1)[1]
    assets = {x['name']: x['browser_download_url'] for x in rel['assets']}
    sums_name = f'veracrypt-{version}-sha256sum.txt'
    print('VeraCrypt', version)

    for plat in a.platforms:
        d = os.path.join(OUT, plat)
        if os.path.isdir(d):
            # Rimuove gli installer di versioni precedenti.
            for f in os.listdir(d):
                if version not in f and not f.startswith('fuse-t'):
                    os.remove(os.path.join(d, f))
        os.makedirs(d, exist_ok=True)
        print(plat)
        download(assets[sums_name], os.path.join(d, sums_name))
        download(assets[sums_name + '.sig'], os.path.join(d, sums_name + '.sig'))
        sums = parse_sums(open(os.path.join(d, sums_name), encoding='utf-8-sig').read())
        files = []
        for t in TARGETS[plat]:
            name = asset_name(version, t)
            if name not in assets:
                print('  non disponibile:', name)
                continue
            p = os.path.join(d, name)
            download(assets[name], p)
            h = sha256(p)
            if sums.get(name) != h:
                os.remove(p)
                sys.exit(f'ERRORE: hash di {name} diverso dalla lista ufficiale')
            files.append({'file': name, 'component': 'veracrypt', 'target': t, 'sha256': h})
        manifest = {'veracrypt_version': version, 'fuse_t_version': '', 'sums': sums_name, 'sums_sig': sums_name + '.sig', 'files': files}

        if plat == 'macos':
            ft = get_json(FUSE_T_API)
            pkg = next(x for x in ft['assets'] if x['name'].endswith('.pkg'))
            for f in os.listdir(d):
                if f.startswith('fuse-t') and f != pkg['name']:
                    os.remove(os.path.join(d, f))
            p = os.path.join(d, pkg['name'])
            download(pkg['browser_download_url'], p)
            if sys.platform == 'darwin':
                # Il pacchetto deve essere firmato con un certificato Developer ID e notarizzato.
                r = subprocess.run(['pkgutil', '--check-signature', p], capture_output=True, text=True)
                if r.returncode != 0 or 'Developer ID Installer' not in r.stdout:
                    sys.exit('ERRORE: firma del pacchetto FUSE-T non valida\n' + r.stdout + r.stderr)
                print('  firma FUSE-T:', r.stdout.split('\n')[1].strip() if '\n' in r.stdout else 'ok')
            manifest['fuse_t_version'] = ft['tag_name']
            manifest['files'].append({'file': pkg['name'], 'component': 'fuse-t', 'target': 'macos', 'sha256': sha256(p)})

        json.dump(manifest, open(os.path.join(d, 'manifest.json'), 'w'), indent=2)
        print('  manifest.json:', ', '.join(f['file'] for f in manifest['files']))


if __name__ == '__main__':
    main()

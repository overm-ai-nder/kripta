#!/usr/bin/env python3
"""Prepara la pubblicazione su Cloudflare Pages (chiamato da deploy-cf.sh).

* copia site/out/ in _deploy/, tranne i file oltre 25 MiB (limite per file di Pages);
* carica quei file nel bucket R2 "kripta-downloads" (stesso percorso dopo download/), solo se cambiati;
* scrive lib/published.js: file scaricabili pubblicati ora (PUBLISHED) e quelli serviti da R2 (LARGE);
* aggiunge _headers.
"""
import hashlib, json, os, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, '..', 'out')
DEPLOY = os.path.join(HERE, '_deploy')
LIMIT = 25 * 1024 * 1024
BUCKET = 'kripta-downloads'
STAMP = os.path.join(HERE, '.r2-uploaded.json')


def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def main():
    if not os.path.isfile(os.path.join(OUT, 'index.html')):
        sys.exit('site/out mancante: eseguire python3 site/build.py')
    shutil.rmtree(DEPLOY, ignore_errors=True)
    published, large = [], []
    for dirpath, _, names in os.walk(OUT):
        for n in names:
            if n == '.DS_Store':
                continue
            src = os.path.join(dirpath, n)
            rel = os.path.relpath(src, OUT).replace(os.sep, '/')
            if rel.startswith('download/'):
                published.append(rel)
            if os.path.getsize(src) > LIMIT:
                if not rel.startswith('download/'):
                    sys.exit(f'{rel}: oltre 25 MiB e fuori da download/, non pubblicabile su Pages')
                large.append(rel)
                continue
            dst = os.path.join(DEPLOY, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
    shutil.copy2(os.path.join(HERE, '_headers'), DEPLOY)

    try:
        stamp = json.load(open(STAMP))
    except (OSError, ValueError):
        stamp = {}
    for rel in large:
        src = os.path.join(OUT, rel)
        key = rel[len('download/'):]
        digest = sha256(src)
        if stamp.get(key) == digest:
            print('R2 già aggiornato:', key)
            continue
        print('Carico su R2:', key, f'({os.path.getsize(src) / 1e6:.1f} MB)')
        subprocess.run(['npx', '-y', 'wrangler', 'r2', 'object', 'put', f'{BUCKET}/{key}', '--file', src, '--remote',
                        '--content-type', 'application/octet-stream'], check=True, cwd=HERE)
        stamp[key] = digest
        json.dump(stamp, open(STAMP, 'w'), indent=1)

    with open(os.path.join(HERE, 'lib', 'published.js'), 'w') as f:
        f.write('// Generato da prepare.py: file scaricabili pubblicati ora e file serviti dal bucket R2.\n')
        f.write('export const PUBLISHED = new Set(' + json.dumps(sorted(published), indent=1) + ');\n')
        f.write('export const LARGE = new Set(' + json.dumps(sorted(large), indent=1) + ');\n')
    print(f'_deploy pronto: {len(published)} file scaricabili, {len(large)} su R2')


if __name__ == '__main__':
    main()

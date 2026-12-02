#!/usr/bin/env python3
"""Compone i manuali utente (src/<lingua>.html → manuale-utente-<lingua>.html) e li stampa in PDF.

    python3 docs/manuale/build.py            # tutte le lingue, HTML + PDF
    python3 docs/manuale/build.py it --no-pdf

Ogni sorgente contiene solo il corpo del manuale; {L} viene sostituito con il codice della lingua
(le schermate sono in img/<lingua>/, generate da tools/screenshots/make.py).
"""
import os, re, subprocess, sys, shutil
D = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(D, '..', '..'))
CHROME = os.environ.get('CHROME', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
LANGS = {'it': 'ltr', 'en': 'ltr', 'fr': 'ltr', 'es': 'ltr', 'de': 'ltr', 'ru': 'ltr', 'ar': 'rtl', 'zh': 'ltr', 'ja': 'ltr'}

def build(code, pdf=True):
    body = open(os.path.join(D, 'src', f'{code}.html'), encoding='utf-8').read().replace('{L}', code)
    title = re.search(r'<!--\s*title:\s*(.*?)\s*-->', body).group(1)
    css = open(os.path.join(D, 'manual.css'), encoding='utf-8').read()
    html = (f'<!doctype html>\n<html lang="{code}" dir="{LANGS[code]}">\n<head>\n<meta charset="utf-8">\n'
            f'<title>{title}</title>\n<style>\n{css}</style>\n</head>\n<body>\n{body}\n</body>\n</html>\n')
    out = os.path.join(D, f'manuale-utente-{code}.html')
    open(out, 'w', encoding='utf-8').write(html)
    if pdf:
        p = os.path.join(D, 'pdf', f'Kripta-manual-{code}.pdf')
        subprocess.run([CHROME, '--headless=new', '--disable-gpu', '--allow-file-access-from-files', '--no-pdf-header-footer',
                        f'--print-to-pdf={p}', 'file://' + out], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.makedirs(os.path.join(ROOT, 'dist', 'manuale'), exist_ok=True)
        shutil.copy(p, os.path.join(ROOT, 'dist', 'manuale'))
    print(code, 'ok')

if __name__ == '__main__':
    args = [a for a in sys.argv[1:] if not a.startswith('-')] or list(LANGS)
    for c in args:
        build(c, '--no-pdf' not in sys.argv)

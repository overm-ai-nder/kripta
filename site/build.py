#!/usr/bin/env python3
"""Genera il sito locale di Kripta (site/out/) in tutte le lingue, con tutti i file da scaricare.

    python3 site/build.py

Il sito è statico e funziona senza server né Internet: aprire site/out/index.html nel browser
(oppure servirlo con `python3 -m http.server -d site/out`). I file scaricabili vengono copiati in
site/out/download/ da dist/ (pacchetti), docs/manuale/pdf/ (manuali) e app/ui/lang/ (lingue XML).
"""
import hashlib, html, json, os, shutil, sys, zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import site_legal as SL      # piè di pagina, cookie e pagine Privacy / Cookie / Note legali comuni ai siti bytenooks
import contact_form as CF    # modulo contatti comune ai siti bytenooks (invio: /api/contact in serve.py)
import kripta_legal as KL
import kripta_license as KLIC

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
OUT = os.path.join(ROOT, 'site', 'out')
VERSION = '2.3.2'
LANGS = ['it', 'en', 'fr', 'es', 'de', 'ru', 'ar', 'zh', 'ja']
NAMES = {'it': 'Italiano', 'en': 'English', 'fr': 'Français', 'es': 'Español', 'de': 'Deutsch', 'ru': 'Русский', 'ar': 'العربية', 'zh': '中文', 'ja': '日本語'}
RTL = {'ar'}

LEGAL = SL.Site(app='Kripta', version=VERSION, counter=True, app_privacy=KL.KRIPTA_PRIVACY, marks=KL.KRIPTA_MARKS, license=KLIC.LICENSE)

# Colori del sito per il modulo contatti, il piè di pagina e le pagine legali (variabili --cf-* dei moduli comuni).
CF_VARS = '''
:root { --cf-text:#0d3b4f; --cf-muted:#5f7884; --cf-input:#fff; --cf-panel:#fff; --cf-border:#d6e4ea; --cf-accent:#15898a; --cf-on-accent:#fff; --cf-ok:#15803d; --cf-err:#c2410c; --bn-footer-bg:#0b1f3a; }
footer.bn-footer { --cf-text:#fff; --cf-muted:#8fb3bf; --cf-border:#1d3556; --cf-accent:#1fa3a0; margin-top:50px; }
.bn-docpage { background: var(--bg); }
.cf-section h2 { margin-top: 0; }
'''

# Testi del sito (i testi dell'app sono in app/ui/lang/*.xml).
T = json.load(open(os.path.join(os.path.dirname(__file__), 'strings.json'), encoding='utf-8'))

# Pacchetti: (chiave testo, percorso in dist/)
PACKAGES = [
    ('windows', 'windows/Kripta_{v}_x64-setup.exe'),
    ('macos', 'macos/Kripta_{v}_universal.dmg'),
    ('macos_pkg', 'macos/Kripta-{v}.pkg'),
    ('deb', 'linux/Kripta_{v}_amd64.deb'),
    ('rpm', 'linux/Kripta-{v}-1.x86_64.rpm'),
    ('appimage', 'linux/Kripta_{v}_amd64.AppImage'),
    ('rpi', 'server/kripta-server_{v}_arm64.deb'),
]


def size(n):
    for u in ['B', 'KB', 'MB', 'GB']:
        if n < 1000 or u == 'GB':
            return f'{n:.0f} {u}' if u in ('B', 'KB') else f'{n:.1f} {u}'
        n /= 1000


def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def copy(src, rel):
    dst = os.path.join(OUT, 'download', rel)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    try:
        os.link(src, dst)  # collegamento: nessuna copia doppia su disco
    except OSError:
        shutil.copy2(src, dst)
    return 'download/' + rel


def collect():
    files = {'packages': [], 'manuals': [], 'langs': []}
    for key, rel in PACKAGES:
        src = os.path.join(ROOT, 'dist', rel.format(v=VERSION))
        if os.path.exists(src):
            name = os.path.basename(src)
            files['packages'].append((key, copy(src, 'kripta/' + name), os.path.getsize(src), sha256(src)))
    for c in LANGS:
        pdf = os.path.join(ROOT, 'docs/manuale/pdf', f'Kripta-manual-{c}.pdf')
        if os.path.exists(pdf):
            files['manuals'].append((c, copy(pdf, f'manuali/Kripta-manual-{c}.pdf'), os.path.getsize(pdf)))
        x = os.path.join(ROOT, 'app/ui/lang', f'{c}.xml')
        files['langs'].append((c, copy(x, f'lingue/{c}.xml'), os.path.getsize(x)))
    # Manuali HTML consultabili nel browser (con le schermate).
    man = os.path.join(ROOT, 'docs/manuale')
    for dirpath, _, names in os.walk(os.path.join(man, 'img')):
        for n in names:
            if n.endswith('.png'):
                src = os.path.join(dirpath, n)
                dst = os.path.join(OUT, 'manuale', os.path.relpath(src, man))
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                try: os.link(src, dst)
                except OSError: shutil.copy2(src, dst)
    for c in LANGS:
        shutil.copy2(os.path.join(man, f'manuale-utente-{c}.html'), os.path.join(OUT, 'manuale'))
    # Archivi completi.
    for name, items in [('Kripta-manuali-tutte-le-lingue.zip', files['manuals']), ('Kripta-lingue-xml.zip', files['langs'])]:
        z = os.path.join(OUT, 'download', name)
        with zipfile.ZipFile(z, 'w', zipfile.ZIP_DEFLATED) as zf:
            for it in items:
                zf.write(os.path.join(OUT, it[1]), os.path.basename(it[1]))
        files[name] = ('download/' + name, os.path.getsize(z))
    kit = make_kit()
    if kit:
        files['kit'] = (copy(kit, 'kripta/' + os.path.basename(kit)), os.path.getsize(kit), sha256(kit))
    sums = '\n'.join(f'{p[3]}  {os.path.basename(p[1])}' for p in files['packages'])
    open(os.path.join(OUT, 'download', 'kripta', 'SHA256SUMS.txt'), 'w').write(sums + '\n')
    return files


def assets():
    a = os.path.join(OUT, 'assets')
    os.makedirs(a, exist_ok=True)
    for f in ['emblem-256.png', 'wordmark-white.png', 'banner.png']:
        shutil.copy2(os.path.join(ROOT, 'app/ui/assets', f), a)
    for c in LANGS:
        for s in ['home', 'settings', 'unlock', 'wiz2', 'noconfig']:
            src = os.path.join(ROOT, 'docs/manuale/img', c, f'{s}.png')
            if os.path.exists(src):
                os.makedirs(os.path.join(a, c), exist_ok=True)
                shutil.copy2(src, os.path.join(a, c, f'{s}.png'))
    here = os.path.dirname(__file__)
    css = open(os.path.join(here, 'site.css'), encoding='utf-8').read() + CF_VARS + CF.CSS + SL.CSS
    open(os.path.join(a, 'site.css'), 'w', encoding='utf-8').write(css)
    for f in ['counters.js', 'contact.js', 'consent.js']:
        shutil.copy2(os.path.join(here, f), a)


def page(c, files):
    t = T[c]
    e = html.escape
    rtl = c in RTL
    langs = ''.join(f'<a href="../{l}/index.html"{" class=on" if l == c else ""} lang="{l}">{NAMES[l]}</a>' for l in LANGS)
    feats = ''.join(f'<div class="feat"><b>{e(a)}</b><span>{e(b)}</span></div>' for a, b in t['features'])
    steps = ''.join(f'<li><b>{e(a)}</b><span>{e(b)}</span></li>' for a, b in t['steps'])
    dlc = lambda href: f'<span class="dlc" data-f="{e(href)}" title="{e(t["dl_count"])}" hidden></span>'
    rows = ''
    for key, href, sz, h in files['packages']:
        os_name, note = t['pkg'][key]
        rows += (f'<tr><td><b>{e(os_name)}</b><div class="muted">{e(note)}</div></td>'
                 f'<td class="ltr"><code>{e(os.path.basename(href))}</code><div class="hash" title="SHA-256">{h[:16]}…</div></td>'
                 f'<td class="num">{size(sz)}</td><td><a class="btn" href="../{href}" download>{e(t["download"])}</a>{dlc(href)}</td></tr>')
    if not rows:
        rows = f'<tr><td colspan="4" class="muted">{e(t["no_packages"])}</td></tr>'
    mans = ''.join(f'<a class="chipdl" href="../{href}" download lang="{l}"><b>{NAMES[l]}</b><span>PDF · {size(sz)}{dlc(href)}</span></a>' for l, href, sz in files['manuals'])
    mans += f'<a class="chipdl alt" href="../manuale/manuale-utente-{c}.html" lang="{c}"><b>{NAMES[c]}</b><span>HTML</span></a>'
    xmls = ''.join(f'<a class="chipdl" href="../{href}" download lang="{l}"><b>{NAMES[l]}</b><span>{l}.xml · {size(sz)}{dlc(href)}</span></a>' for l, href, sz in files['langs'])
    zm = files['Kripta-manuali-tutte-le-lingue.zip']; zl = files['Kripta-lingue-xml.zip']
    shot = lambda s, cap: f'<figure><img src="../assets/{c}/{s}.png" alt="" loading="lazy"><figcaption>{e(cap)}</figcaption></figure>'
    return f'''<!doctype html>
<html lang="{c}" dir="{"rtl" if rtl else "ltr"}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kripta — {e(t["title"])}</title>
<link rel="icon" href="../assets/emblem-256.png">
<link rel="stylesheet" href="../assets/site.css">
</head>
<body>
<header class="top"><div class="wrap">
  <a class="brand" href="index.html"><img src="../assets/emblem-256.png" alt=""><img src="../assets/wordmark-white.png" alt="Kripta" class="wm"></a>
  <nav class="sections"><a href="#features">{e(t["nav_features"])}</a><a href="#download">{e(t["nav_download"])}</a><a href="#manuals">{e(t["nav_manuals"])}</a><a href="#languages">{e(t["nav_languages"])}</a><a href="#it">{e(t["nav_it"])}</a><a href="#contatti">{e(CF.T[c]["nav"])}</a></nav>
  <details class="langs"><summary>{NAMES[c]}</summary><div>{langs}</div></details>
</div></header>

<section class="hero"><div class="wrap hero-grid">
  <div>
    <span class="badge">{e(t["badge"]).replace("{v}", VERSION)}</span>
    <h1>{e(t["title"])}</h1>
    <p>{e(t["subtitle"])}</p>
    <div class="cta"><a class="btn big" href="#download">{e(t["cta"])}</a><a class="btn ghost big" href="#manuals">{e(t["nav_manuals"])}</a></div>
  </div>
  <img src="../assets/banner.png" alt="" class="banner">
</div></section>

<main class="wrap">
  <section id="features"><h2>{e(t["features_title"])}</h2><div class="feats">{feats}</div>
    <div class="shots">{shot("home", t["shot_home"])}{shot("noconfig", t["shot_setup"])}{shot("settings", t["shot_settings"])}</div>
  </section>

  <section id="start"><h2>{e(t["steps_title"])}</h2><ol class="steps">{steps}</ol></section>

  <section id="download"><h2>{e(t["download_title"])}</h2>
    <p class="muted">{e(t["download_hint"])}</p>
    <p class="dltotal" id="dl-total" hidden>{e(t["dl_total"])}: <b></b></p>
    <div class="tablewrap"><table><thead><tr><th>{e(t["col_system"])}</th><th>{e(t["col_file"])}</th><th>{e(t["col_size"])}</th><th></th></tr></thead><tbody>{rows}</tbody></table></div>
    <p class="muted small"><a href="../download/kripta/SHA256SUMS.txt" download>SHA256SUMS.txt</a> · {e(t["checksums"])}</p>
    <p class="muted small"><a href="{KLIC.REPO}" rel="noopener">GitHub</a> · {e(t["source"])}</p>
  </section>

  <section id="manuals"><h2>{e(t["manuals_title"])}</h2><p class="muted">{e(t["manuals_hint"])}</p>
    <div class="chips">{mans}</div>
    <p><a class="btn ghost" href="../{zm[0]}" download>{e(t["zip_manuals"])} · {size(zm[1])}</a>{dlc(zm[0])}</p>
  </section>

  <section id="languages"><h2>{e(t["languages_title"])}</h2><p class="muted">{e(t["languages_hint"])}</p>
    <div class="chips">{xmls}</div>
    <p><a class="btn ghost" href="../{zl[0]}" download>{e(t["zip_langs"])} · {size(zl[1])}</a>{dlc(zl[0])}</p>
  </section>

  <section id="it"><h2>{e(t["it_title"])}</h2><p>{e(t["it_text"])}</p>
<pre class="ltr">sudo kripta setup --role server --host kripta.example.com --port 443 --org "ACME"</pre>
    <p class="muted">{e(t["it_more"])}</p>
  </section>

  {CF.contact_section('Kripta', c, wrap_class='cf-wrap')}
</main>
{SL.footer(LEGAL, c, '#contatti', 'privacy.html', 'cookie.html', 'legal.html')}
{SL.consent_html(c, 'cookie.html')}
<script src="../assets/counters.js" defer></script>
<script src="../assets/contact.js" defer></script>
<script src="../assets/consent.js" defer></script>
</body>
</html>
'''


def legal_pages(c):
    foot = SL.footer(LEGAL, c, 'index.html#contatti', 'privacy.html', 'cookie.html', 'legal.html')
    consent = SL.consent_html(c, 'cookie.html')
    css = '<link rel="icon" href="../assets/emblem-256.png">\n<link rel="stylesheet" href="../assets/site.css">'
    bodies = {'privacy': SL.privacy(LEGAL, c, 'cookie.html'), 'cookie': SL.cookie(LEGAL, c, 'privacy.html'), 'legal': SL.legal(LEGAL, c)}
    titles = {'privacy': SL.T[c]['pv_title'], 'cookie': SL.T[c]['ckp_title'], 'legal': SL.T[c]['lg_title']}
    for kind, body in bodies.items():
        langs = ' · '.join((f'<a href="../{l}/{kind}.html" hreflang="{l}" lang="{l}">{NAMES[l]}</a>' if l != c else f'<b>{NAMES[l]}</b>') for l in LANGS)
        page_html = SL.doc_page(lang=c, rtl=c in RTL, title=titles[kind], css_links=css, home_href='index.html', app='Kripta',
                                icon='../assets/emblem-256.png', back_label=SL.T[c]['back'].format(app='Kripta'),
                                langs_line=f'<p class="bn-langs">{langs}</p>', body=body, footer_html=foot, consent=consent,
                                scripts='<script src="../assets/consent.js" defer></script>')
        open(os.path.join(OUT, c, f'{kind}.html'), 'w', encoding='utf-8').write(page_html)


def lang_redirect_js():
    """Reindirizzamento alla lingua del browser (file esterno: la CSP del sito non ammette script in linea)."""
    return f'''(function () {{
  var have = {json.dumps(LANGS)};
  var prefs = (navigator.languages || [navigator.language || 'en']).map(function (l) {{ return String(l).toLowerCase().split('-')[0]; }});
  for (var i = 0; i < prefs.length; i++) if (have.indexOf(prefs[i]) >= 0) {{ location.replace(prefs[i] + '/index.html'); return; }}
}})();
'''


def index():
    links = ''.join(f'<a href="{l}/index.html" lang="{l}">{NAMES[l]}</a>' for l in LANGS)
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kripta</title><link rel="icon" href="assets/emblem-256.png"><link rel="stylesheet" href="assets/site.css">
<script src="assets/lang-redirect.js"></script></head>
<body class="picker"><div><img src="assets/emblem-256.png" alt="" width="96"><img src="assets/wordmark-white.png" alt="Kripta" height="48"><nav>{links}</nav></div></body></html>
'''


# Aggiornamenti automatici: chiave del pacchetto in kripta_core::update::kind per ogni voce di PACKAGES.
UPDATE_KINDS = {'windows': 'windows-nsis', 'macos_pkg': 'macos-pkg', 'deb': 'linux-deb-amd64', 'rpm': 'linux-rpm-x86_64',
                'appimage': 'linux-appimage-amd64', 'rpi': 'server-deb-arm64'}
SITE_URL = 'https://kripta.bytenooks.com'
RELEASE_KEY = os.path.expanduser('~/.kripta-release/release.key')
# Note di rilascio mostrate nell'avviso di aggiornamento (le altre lingue ricevono l'inglese).
RELEASE_NOTES = {
    'it': 'Allo sblocco la chiavetta non apre più da sola una finestra del Finder: resta montata e visibile, la apri tu con un doppio clic. Sblocco e blocco funzionano anche se la chiavetta era stata tolta senza bloccarla. Chiavette aziendali con sblocco automatico: se il server consente l\'apertura fuori dall\'azienda, scegli una password per aprirle anche su computer senza Kripta. Con Kripta nascosto, all\'inserimento compare solo una piccola finestra per la password; le chiavette aziendali con sblocco automatico si aprono senza finestre. Alla cifratura scegli il nome dell\'unità. La console del server permette di eliminare postazioni e file di configurazione.',
    'en': 'Unlocking a drive no longer opens a Finder window by itself: the drive stays mounted and visible, and you open it with a double-click. Unlocking and locking also work after a drive was removed without locking it. Company drives with automatic unlock: if the server allows opening outside the company, you choose a password to open them on computers without Kripta too. With Kripta hidden, inserting a drive shows only a small password window; company drives with automatic unlock open with no window. You choose the drive name when encrypting. The server console can delete workstations and configuration files.',
    'fr': 'Le déverrouillage n\'ouvre plus de lui-même une fenêtre du Finder : la clé reste montée et visible, vous l\'ouvrez d\'un double-clic. Le déverrouillage et le verrouillage fonctionnent aussi après un retrait de la clé sans la verrouiller. Clés d\'entreprise à déverrouillage automatique : si le serveur autorise l\'ouverture hors de l\'entreprise, vous choisissez un mot de passe pour les ouvrir aussi sur des ordinateurs sans Kripta. Kripta masqué, l\'insertion d\'une clé n\'affiche qu\'une petite fenêtre de mot de passe ; les clés d\'entreprise à déverrouillage automatique s\'ouvrent sans fenêtre. Vous choisissez le nom du lecteur lors du chiffrement. La console du serveur permet de supprimer postes et fichiers de configuration.',
    'es': 'Al desbloquear, la memoria ya no abre sola una ventana del Finder: queda montada y visible, y la abres con doble clic. El desbloqueo y el bloqueo funcionan también si la memoria se retiró sin bloquearla. Memorias de empresa con desbloqueo automático: si el servidor permite abrirlas fuera de la empresa, eliges una contraseña para abrirlas también en ordenadores sin Kripta. Con Kripta oculto, al conectar una memoria solo aparece una ventana pequeña para la contraseña; las memorias de empresa con desbloqueo automático se abren sin ventanas. Eliges el nombre de la unidad al cifrar. La consola del servidor permite eliminar equipos y archivos de configuración.',
    'de': 'Beim Entsperren öffnet sich kein Finder-Fenster mehr von selbst: Der Stick bleibt eingebunden und sichtbar, Sie öffnen ihn per Doppelklick. Entsperren und Sperren funktionieren auch, wenn der Stick ohne Sperren abgezogen wurde. Firmen-Sticks mit automatischem Entsperren: Erlaubt der Server das Öffnen außerhalb der Firma, wählen Sie ein Passwort, um sie auch auf Computern ohne Kripta zu öffnen. Bei ausgeblendetem Kripta erscheint beim Anschließen nur ein kleines Passwortfenster; Firmen-Sticks mit automatischem Entsperren öffnen sich ohne Fenster. Den Laufwerksnamen wählen Sie beim Verschlüsseln. In der Server-Konsole lassen sich Arbeitsplätze und Konfigurationsdateien löschen.',
}


# Kit di apertura (area in chiaro delle chiavette): Kripta portabile per Windows con gli installer di
# VeraCrypt (x64), Kripta.app per Mac, LEGGIMI.html. Elencato nell'elenco firmato come «open-kit».
def make_kit():
    import kit_readme
    exe = os.path.join(ROOT, 'dist/windows/kripta-portable.exe')
    app = os.path.join(ROOT, 'dist/macos/Kripta.app')
    vc = os.path.join(ROOT, 'app/src-tauri/resources/veracrypt/windows')
    if not (os.path.exists(exe) and os.path.isdir(app)):
        print('ATTENZIONE: kripta-portable.exe o Kripta.app mancanti in dist/: kit di apertura NON creato')
        return None
    out = os.path.join(ROOT, 'dist/kit', f'Kripta-kit-{VERSION}.zip')
    os.makedirs(os.path.dirname(out), exist_ok=True)
    man = json.load(open(os.path.join(vc, 'manifest.json')))
    man['files'] = [f for f in man['files'] if f['target'] == 'windows-x64']
    fixed = (2024, 1, 1, 0, 0, 0)  # data fissa: archivio riproducibile
    def add(zf, name, data=None, src=None):
        zi = zipfile.ZipInfo(name, fixed)
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = (0o755 << 16)
        zf.writestr(zi, data if data is not None else open(src, 'rb').read())
    with zipfile.ZipFile(out + '.tmp', 'w') as zf:
        add(zf, 'LEGGIMI.html', kit_readme.render().encode('utf-8'))
        add(zf, '.kripta-kit', json.dumps({'format': 'kripta-kit/1', 'version': VERSION}).encode())
        add(zf, 'Kripta.exe', src=exe)
        add(zf, 'veracrypt/manifest.json', json.dumps(man, indent=2).encode())
        for f in [man['sums'], man['sums_sig']] + [f['file'] for f in man['files']]:
            add(zf, 'veracrypt/' + f, src=os.path.join(vc, f))
        for dirpath, dirs, names in os.walk(app):
            dirs.sort()
            for n in sorted(names):
                if n == '.DS_Store' or n.startswith('._'):
                    continue
                p = os.path.join(dirpath, n)
                if os.path.islink(p):
                    raise SystemExit(f'collegamento simbolico nel bundle (non supportato su FAT32): {p}')
                add(zf, 'Kripta.app/' + os.path.relpath(p, app), src=p)
    os.replace(out + '.tmp', out)
    total = sum(i.file_size for i in zipfile.ZipFile(out).infolist())
    if total > 300 * 1024 * 1024:
        raise SystemExit(f'kit di apertura troppo grande per la partizione da 320 MiB: {total} byte')
    print(f'Kit di apertura: {os.path.relpath(out, ROOT)} ({size(os.path.getsize(out))}, {size(total)} estratto)')
    return out


def update_manifest(files):
    """Scrive update/kripta.json (elenco dei pacchetti con dimensione e SHA-256) e lo firma con la
    chiave dei rilasci (strumento `kripta-escrow release-sign`). Senza la chiave l'elenco non viene
    pubblicato e le copie installate non vedono l'aggiornamento."""
    pk = {}
    for key, rel, sz, digest in files['packages']:
        kind = UPDATE_KINDS.get(key)
        if kind:
            name = os.path.basename(rel)
            pk[kind] = {'file': name, 'url': f'{SITE_URL}/{rel}', 'size': sz, 'sha256': digest}
    if files.get('kit'):
        rel, sz, digest = files['kit']
        pk['open-kit'] = {'file': os.path.basename(rel), 'url': f'{SITE_URL}/{rel}', 'size': sz, 'sha256': digest}
    import datetime
    m = {'format': 'kripta-update/1', 'version': VERSION, 'date': datetime.date.today().isoformat(), 'notes': RELEASE_NOTES, 'packages': pk}
    d = os.path.join(OUT, 'update')
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, 'kripta.json')
    open(path, 'w', encoding='utf-8').write(json.dumps(m, indent=1, ensure_ascii=False) + '\n')
    tool = next((os.path.join(ROOT, 'target', b, 'kripta-escrow') for b in ('release', 'debug') if os.path.exists(os.path.join(ROOT, 'target', b, 'kripta-escrow'))), None)
    if not os.path.exists(RELEASE_KEY) or not tool:
        os.remove(path)
        print('ATTENZIONE: chiave dei rilasci o kripta-escrow mancanti: elenco degli aggiornamenti NON pubblicato')
        return
    import subprocess
    subprocess.run([tool, 'release-sign', '--key', RELEASE_KEY, path], check=True)
    print('Aggiornamenti: update/kripta.json firmato,', len(pk), 'pacchetti')


def main():
    if os.path.isdir(OUT):
        shutil.rmtree(OUT)
    os.makedirs(OUT)
    assets()
    open(os.path.join(OUT, 'assets', 'lang-redirect.js'), 'w', encoding='utf-8').write(lang_redirect_js())
    files = collect()
    update_manifest(files)
    for c in LANGS:
        os.makedirs(os.path.join(OUT, c), exist_ok=True)
        open(os.path.join(OUT, c, 'index.html'), 'w', encoding='utf-8').write(page(c, files))
        legal_pages(c)
    open(os.path.join(OUT, 'index.html'), 'w', encoding='utf-8').write(index())
    print('Sito generato in', os.path.relpath(OUT, ROOT), '·', len(files['packages']), 'pacchetti,', len(files['manuals']), 'manuali,', len(files['langs']), 'lingue')


if __name__ == '__main__':
    main()

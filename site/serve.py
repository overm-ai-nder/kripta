#!/usr/bin/env python3
"""Server del sito di Kripta con contatori di download.

    python3 site/serve.py                          # http://127.0.0.1:8080, contatori in site/data/downloads.sqlite
    python3 site/serve.py --host 0.0.0.0 --port 8080 --db /var/lib/kripta-site/downloads.sqlite

Serve i file di site/out/ (generati da site/build.py). Ogni download di un file in /download/ viene
contato lato server (anche con wget/curl, senza JavaScript):
  * si conta solo una richiesta GET completata con successo (200, oppure 206 che parte dal byte 0),
    così la ripresa di un download interrotto non viene contata due volte;
  * lo stesso indirizzo IP che scarica lo stesso file entro DEDUP_SECONDS conta una volta sola.

Modulo contatti: POST /api/contact (stesso formato e stesse regole di functions/api/contact.js degli altri siti
bytenooks): il messaggio viene inoltrato via Resend e non viene salvato. Configurazione da variabili d'ambiente:
  RESEND_API_KEY (obbligatoria per inviare), CONTACT_FROM (default «Kripta <contatti@bytenooks.com>»),
  CONTACT_TO (default contatti@bytenooks.com), APP_NAME (default «Kripta»: oggetto «[Kripta] - …»).

API:  GET /api/downloads  →  {"total": 123, "files": {"download/kripta/Kripta_1.2.0_x64-setup.exe": 45, ...}}
Le pagine del sito leggono questa API e mostrano i contatori; aperte da file:// li nascondono.

Dietro un reverse proxy (nginx) impostare --trust-proxy per usare X-Forwarded-For come indirizzo del client.
"""
import argparse, base64, json, os, posixpath, re, sqlite3, threading, time, urllib.error, urllib.parse, urllib.request
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
DEDUP_SECONDS = 600


# ------------------------------------------------------------------ modulo contatti
MAX_FILE = 3 * 1024 * 1024
MAX_BODY = 6 * 1024 * 1024
TOPICS = {'question': 'Domanda generale', 'install': 'Installazione', 'bug': 'Segnalazione di un errore',
          'feature': 'Proposta di una nuova funzione', 'translation': 'Traduzioni', 'privacy': 'Privacy e dati personali'}


def _is_text(b):
    head = b[:65536]
    if b'\0' in head:
        return False
    try:
        head.decode('utf-8')
        return True
    except UnicodeDecodeError:
        # Potrebbe essere troncato a metà di un carattere multibyte.
        try:
            head[:-3].decode('utf-8')
            return True
        except UnicodeDecodeError:
            return False


FILE_TYPES = {  # estensione → verifica dei primi byte
    'pdf': lambda b: b[:5] == b'%PDF-',
    'png': lambda b: b[:8] == b'\x89PNG\r\n\x1a\n',
    'jpg': lambda b: b[:3] == b'\xff\xd8\xff',
    'jpeg': lambda b: b[:3] == b'\xff\xd8\xff',
    'gif': lambda b: b[:4] == b'GIF8',
    'webp': lambda b: b[:4] == b'RIFF' and b[8:12] == b'WEBP',
    'zip': lambda b: b[:4] == b'PK\x03\x04',
    'xml': lambda b: _is_text(b) and b[:64].decode('utf-8', 'ignore').lstrip('\ufeff').lstrip().startswith('<'),
    'txt': _is_text,
    'log': _is_text,
}


def _s(v, n):
    return v.strip()[:n] if isinstance(v, str) else ''


class Contact:
    def __init__(self):
        self.lock = threading.Lock()
        self.hits = {}  # ip -> [istanti degli invii]

    def allowed(self, ip):
        now = time.time()
        with self.lock:
            recent = [t for t in self.hits.get(ip, []) if now - t < 600]
            if len(recent) >= 5:
                self.hits[ip] = recent
                return False
            self.hits[ip] = recent + [now]
            return True

    def handle(self, body, ip):
        """Restituisce (stato HTTP, risposta JSON)."""
        try:
            b = json.loads(body)
        except ValueError:
            return 400, {'error': 'fields'}
        if not isinstance(b, dict):
            return 400, {'error': 'fields'}
        if b.get('website'):
            return 200, {'ok': True}  # campo esca: compilato solo dai bot
        email, key = _s(b.get('email'), 200), _s(b.get('topic'), 40)
        other = _s(b.get('other'), 120)
        topic = (other and f'Altro: {other}') if key == 'other' else TOPICS.get(key, '')
        subject = re.sub(r'[\r\n]+', ' ', _s(b.get('subject'), 200))
        message, lang = _s(b.get('message'), 20000), _s(b.get('lang'), 10)
        if not re.match(r'^[^\s@]+@[^\s@]+\.[^\s@]+$', email) or not topic or not subject or not message:
            return 400, {'error': 'fields'}
        attachments = []
        f = b.get('file')
        if isinstance(f, dict):
            name = re.sub(r'[^\w.\- ]', '_', _s(f.get('name'), 120))
            ext = name.rsplit('.', 1)[-1].lower() if '.' in name else ''
            raw = re.sub(r'\s+', '', _s(f.get('data'), MAX_FILE * 2))
            try:
                data = base64.b64decode(raw, validate=True)
            except ValueError:
                data = b''
            if ext not in FILE_TYPES or not data or len(data) > MAX_FILE or not FILE_TYPES[ext](data):
                return 400, {'error': 'file'}
            attachments.append({'filename': name, 'content': raw})
        if not self.allowed(ip):
            return 429, {'error': 'mail'}
        api_key = os.environ.get('RESEND_API_KEY')
        sender = os.environ.get('CONTACT_FROM', 'Kripta <contatti@bytenooks.com>')
        to = os.environ.get('CONTACT_TO', 'contatti@bytenooks.com')
        app = os.environ.get('APP_NAME', 'Kripta')
        if not api_key:
            return 503, {'error': 'mail'}
        text = f'{topic}\n\n{message}\n\n--\nDa: {email}\nA: {to}\nLingua del sito: {lang or "?"}\n'
        payload = json.dumps({'from': sender, 'to': [to], 'reply_to': email, 'subject': f'[{app}] - {subject}',
                              'text': text, 'attachments': attachments}).encode()
        req = urllib.request.Request('https://api.resend.com/emails', data=payload, method='POST',
                                     headers={'Authorization': f'Bearer {api_key}', 'Content-Type': 'application/json',
                                              'User-Agent': 'kripta-site'})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                r.read()
            return 200, {'ok': True}
        except (urllib.error.URLError, OSError) as err:
            detail = err.read().decode('utf-8', 'replace') if isinstance(err, urllib.error.HTTPError) else str(err)
            print(f'contatti: invio non riuscito: {detail}')
            return 502, {'error': 'mail'}


# ------------------------------------------------------------------ contatori
class Counter:
    def __init__(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('CREATE TABLE IF NOT EXISTS downloads (file TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 0, last_unix INTEGER)')
        self.db.commit()
        self.lock = threading.Lock()
        self.recent = {}  # (ip, file) -> istante dell'ultimo conteggio

    def hit(self, file, ip):
        now = time.time()
        with self.lock:
            if len(self.recent) > 50000:
                self.recent = {k: t for k, t in self.recent.items() if now - t < DEDUP_SECONDS}
            if now - self.recent.get((ip, file), 0) < DEDUP_SECONDS:
                return
            self.recent[(ip, file)] = now
            self.db.execute('INSERT INTO downloads(file, count, last_unix) VALUES(?, 1, ?) '
                            'ON CONFLICT(file) DO UPDATE SET count = count + 1, last_unix = excluded.last_unix', (file, int(now)))
            self.db.commit()

    def snapshot(self):
        with self.lock:
            rows = self.db.execute('SELECT file, count FROM downloads ORDER BY file').fetchall()
        return {'total': sum(c for _, c in rows), 'files': {f: c for f, c in rows}}


def make_handler(root, counter, trust_proxy, contact):
    class Handler(SimpleHTTPRequestHandler):
        server_version = 'KriptaSite'
        sys_version = ''

        def __init__(self, *a, **kw):
            super().__init__(*a, directory=root, **kw)

        def client_ip(self):
            if trust_proxy:
                fwd = self.headers.get('X-Forwarded-For', '')
                if fwd:
                    return fwd.split(',')[0].strip()
            return self.client_address[0]

        def rel_path(self):
            p = posixpath.normpath(urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)).lstrip('/')
            return p

        def end_headers(self):
            if self.rel_path().startswith('download/'):
                self.send_header('Cache-Control', 'no-cache')
            # stessi header di sicurezza di Cloudflare (cloudflare/_headers); HSTS lo aggiunge il proxy HTTPS
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'strict-origin-when-cross-origin')
            self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                             "img-src 'self' data:; connect-src 'self'; font-src 'self'; form-action 'self'; "
                             "frame-ancestors 'none'; base-uri 'self'; object-src 'none'")
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()')
            super().end_headers()

        def send_json(self, status, obj):
            body = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.rel_path() != 'api/contact':
                return self.send_json(405, {'error': 'method'})
            try:
                n = int(self.headers.get('Content-Length') or 0)
            except ValueError:
                n = -1
            if n <= 0 or n > MAX_BODY:
                return self.send_json(413 if n > MAX_BODY else 400, {'error': 'file' if n > MAX_BODY else 'fields'})
            status, obj = contact.handle(self.rfile.read(n), self.client_ip())
            self.send_json(status, obj)

        def do_GET(self):
            rel = self.rel_path()
            if rel == 'api/downloads':
                return self.send_json(HTTPStatus.OK, counter.snapshot())
            if rel == 'api/contact':
                return self.send_json(405, {'error': 'method'})
            counted = rel.startswith('download/') and os.path.isfile(os.path.join(root, rel))
            rng = self.headers.get('Range')
            if counted and rng and not re.match(r'^\s*bytes\s*=\s*0-', rng):
                counted = False  # ripresa di un download già contato
            super().do_GET()  # SimpleHTTPRequestHandler invia sempre il file intero (200)
            if counted:
                counter.hit(rel, self.client_ip())

        def log_message(self, fmt, *args):
            if not os.environ.get('KRIPTA_SITE_QUIET'):
                super().log_message(fmt, *args)

    return Handler


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--port', type=int, default=8080)
    ap.add_argument('--root', default=os.path.join(HERE, 'out'), help='cartella del sito (default: site/out)')
    ap.add_argument('--db', default=os.path.join(HERE, 'data', 'downloads.sqlite'), help='database dei contatori')
    ap.add_argument('--trust-proxy', action='store_true', help='usa X-Forwarded-For (solo dietro un reverse proxy)')
    a = ap.parse_args()
    if not os.path.isfile(os.path.join(a.root, 'index.html')):
        raise SystemExit(f'{a.root}: sito non trovato, eseguire prima python3 site/build.py')
    counter = Counter(a.db)
    httpd = ThreadingHTTPServer((a.host, a.port), make_handler(os.path.abspath(a.root), counter, a.trust_proxy, Contact()))
    print(f'Sito Kripta su http://{a.host}:{a.port}/ · contatori in {a.db}')
    if not os.environ.get('RESEND_API_KEY'):
        print('Attenzione: RESEND_API_KEY non impostata, il modulo contatti risponderà con un errore (503).')
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()

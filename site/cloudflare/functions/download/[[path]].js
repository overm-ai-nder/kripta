import { BOT_RE, enabled, count } from '../../lib/store.js';
import { PUBLISHED, LARGE } from '../../lib/published.js';

// /download/<percorso> → conta il download (solo GET da un clic in un browser, non robot o scanner) e serve il file:
// i file fino a 25 MiB sono statici del sito (next()), quelli più grandi (es. il .dmg) stanno nel bucket R2
// "kripta-downloads" con lo stesso percorso. Si accettano solo i file pubblicati ora (lib/published.js):
// le versioni vecchie rispondono 404 e non alterano i numeri. Le chiavi del contatore coincidono con
// gli attributi data-f delle pagine ("download/…"), letti da /api/downloads.
export async function onRequest({ request, params, env, next, waitUntil }) {
  const rel = 'download/' + [].concat(params.path || []).join('/');
  if (!PUBLISHED.has(rel)) return new Response('Not found', { status: 404 });
  const method = request.method;
  if (method !== 'GET' && method !== 'HEAD') return new Response('Method not allowed', { status: 405 });
  const range = request.headers.get('range');
  const fresh = !range || /^\s*bytes\s*=\s*0-/.test(range);   // la ripresa di un download non conta di nuovo
  // Solo clic veri: il browser aggiunge Sec-Fetch-User: ?1 quando la richiesta nasce da un gesto dell'utente.
  // Scanner e programmi che si presentano come browser (es. subito dopo la creazione del dominio) non lo mandano.
  const human = request.headers.get('sec-fetch-user') === '?1';
  if (method === 'GET' && fresh && human && enabled(env) && !BOT_RE.test(request.headers.get('user-agent') || '')) {
    // il download non deve mai fallire o rallentare per il contatore
    waitUntil(count(env, rel).catch(() => {}));
  }
  if (!LARGE.has(rel)) return next();

  const key = rel.slice('download/'.length);
  const name = key.split('/').pop();
  const isHead = method === 'HEAD';
  const obj = isHead
    ? await env.DOWNLOADS.head(key)
    : await env.DOWNLOADS.get(key, { onlyIf: request.headers, ...(range ? { range: request.headers } : {}) });
  if (!obj) return new Response('Not found', { status: 404 });
  const h = new Headers();
  obj.writeHttpMetadata(h);
  h.set('etag', obj.httpEtag);
  h.set('accept-ranges', 'bytes');
  h.set('content-disposition', `attachment; filename="${name}"`);
  h.set('cache-control', 'public, max-age=3600');
  h.set('x-robots-tag', 'noindex');
  if (isHead) {
    h.set('content-length', String(obj.size));
    return new Response(null, { status: 200, headers: h });
  }
  if (!('body' in obj)) return new Response(null, { status: 304, headers: h });
  if (range && obj.range) {
    const { offset = 0, length = obj.size - offset } = obj.range;
    h.set('content-range', `bytes ${offset}-${offset + length - 1}/${obj.size}`);
    return new Response(obj.body, { status: 206, headers: h });
  }
  return new Response(obj.body, { headers: h });
}

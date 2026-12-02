// Contatore dei download su Cloudflare D1 (database "bytenooks-stats", tabella downloads(app, k, n)):
// si salvano solo numeri per file, nessun dato dei visitatori. Stessa logica di MarkAI e Gradus.
export const APP = 'kripta';
// robot, script e browser senza interfaccia non vengono contati
export const BOT_RE = /bot|crawl|spider|slurp|preview|facebookexternalhit|curl|wget|python|monitor|headless|puppeteer|playwright|lighthouse|node|undici|axios|go-http|java\/|okhttp|libwww|httpie|postman/i;

export const enabled = (env) => !!env.STATS;

export async function count(env, key) {
  await env.STATS.prepare('INSERT INTO downloads (app, k, n) VALUES (?1, ?2, 1) ON CONFLICT (app, k) DO UPDATE SET n = n + 1')
    .bind(APP, key).run();
}

export async function all(env) {
  const { results } = await env.STATS.prepare('SELECT k, n FROM downloads WHERE app = ?1').bind(APP).all();
  return results;
}

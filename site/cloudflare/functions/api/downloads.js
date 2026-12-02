import { enabled, all } from '../../lib/store.js';

// Contatori per le pagine (stesso formato di site/serve.py): {"total": n, "files": {"download/…": n}}
export async function onRequestGet({ env }) {
  const headers = { 'Cache-Control': 'public, max-age=60, stale-while-revalidate=300' };
  if (!enabled(env)) return Response.json({ total: 0, files: {} }, { status: 503, headers });
  try {
    const files = {};
    let total = 0;
    for (const { k, n } of await all(env)) {
      files[k] = Number(n) || 0;
      total += files[k];
    }
    return Response.json({ total, files }, { headers });
  } catch {
    return Response.json({ total: 0, files: {} }, { status: 503, headers });
  }
}

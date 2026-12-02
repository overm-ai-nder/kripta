// /api/contact: inoltra il messaggio del modulo contatti via Resend. Nulla viene salvato.
// Configurazione in wrangler.toml ([vars]): APP_NAME (prefisso dell'oggetto «[APP_NAME] - »),
// CONTACT_FROM, CONTACT_TO; facoltativo CONTACT_CHOICES (es. "contatti,admin"): il visitatore sceglie
// il destinatario <scelta>@bytenooks.com. La chiave Resend è il secret RESEND_API_KEY.
const MAX_FILE = 3 * 1024 * 1024;
const DOMAIN = 'bytenooks.com';

const ascii = (b, s, e) => String.fromCharCode(...b.subarray(s, e));
const isText = (b) => { try { new TextDecoder('utf-8', { fatal: true }).decode(b.subarray(0, 65536)); return !b.subarray(0, 65536).includes(0); } catch { return false; } };
// Allegati ammessi: estensione e primi byte del file.
const TYPES = {
  pdf: (b) => ascii(b, 0, 5) === '%PDF-',
  png: (b) => [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a].every((x, i) => b[i] === x),
  jpg: (b) => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff,
  jpeg: (b) => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff,
  gif: (b) => ascii(b, 0, 4) === 'GIF8',
  webp: (b) => ascii(b, 0, 4) === 'RIFF' && ascii(b, 8, 12) === 'WEBP',
  zip: (b) => b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04,
  xml: (b) => isText(b) && /^(﻿)?\s*</.test(new TextDecoder().decode(b.subarray(0, 64))),
  txt: isText,
  log: isText,
};

// Argomenti del modulo (il valore arriva come chiave, nell'e-mail si scrive in italiano)
const TOPICS = { question: 'Domanda generale', install: 'Installazione', bug: 'Segnalazione di un errore', feature: 'Proposta di una nuova funzione', translation: 'Traduzioni', privacy: 'Privacy e dati personali' };

const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const json = (obj, status = 200) => Response.json(obj, { status });

function fromBase64(s) {
  try {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return new Uint8Array(0);
  }
}

export async function onRequestPost({ request, env }) {
  let b;
  try { b = await request.json(); } catch { return json({ error: 'fields' }, 400); }
  if (!b || typeof b !== 'object') return json({ error: 'fields' }, 400);
  if (b.website) return json({ ok: true }); // campo esca: compilato solo dai bot

  const email = str(b.email, 200);
  const key = str(b.topic, 40);
  const topic = key === 'other' ? (str(b.other, 120) && `Altro: ${str(b.other, 120)}`) : TOPICS[key] || '';
  const subject = str(b.subject, 200).replace(/[\r\n]+/g, ' ');
  const message = str(b.message, 20000);
  const lang = str(b.lang, 10);
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !topic || !subject || !message) return json({ error: 'fields' }, 400);

  let to = env.CONTACT_TO;
  const choices = String(env.CONTACT_CHOICES || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (choices.length) {
    const pick = str(b.to, 40);
    if (!choices.includes(pick)) return json({ error: 'fields' }, 400);
    to = `${pick}@${DOMAIN}`;
  }

  const attachments = [];
  if (b.file && typeof b.file === 'object') {
    const name = str(b.file.name, 120).replace(/[^\w.\- ]/g, '_');
    const ext = (name.split('.').pop() || '').toLowerCase();
    const raw = str(b.file.data, MAX_FILE * 2).replace(/\s+/g, '');
    const data = fromBase64(raw);
    if (!TYPES[ext] || !data.length || data.length > MAX_FILE || !TYPES[ext](data)) return json({ error: 'file' }, 400);
    attachments.push({ filename: name, content: raw });
  }
  if (!env.RESEND_API_KEY || !to || !env.CONTACT_FROM) return json({ error: 'mail' }, 503);

  // Prima riga: l'argomento, staccato dal testo scritto da chi invia.
  const text = `${topic}\n\n${message}\n\n--\nDa: ${email}\nA: ${to}\nLingua del sito: ${lang || '?'}\n`;
  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: env.CONTACT_FROM, to: [to], reply_to: email, subject: `[${env.APP_NAME}] - ${subject}`, text, attachments }),
    });
    if (!r.ok) throw new Error(`Resend ${r.status}: ${await r.text()}`);
    return json({ ok: true });
  } catch (e) {
    console.error(e);
    return json({ error: 'mail' }, 502);
  }
}

export const onRequest = () => json({ error: 'method' }, 405);

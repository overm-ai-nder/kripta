'use strict';
/* Kripta — traduzioni da file XML (app/ui/lang/<codice>.xml + lingue caricate dall'utente).
 *
 * Formato dei file:
 *   <kripta-language format="1" code="it" name="Italiano" english-name="Italian" dir="ltr">
 *     <string id="home.title">Proteggi i tuoi dati</string>
 *   </kripta-language>
 *
 * Nei testi: {1}, {2}… sono i parametri; {1:size} una dimensione in byte, {1:dur} una durata
 * in secondi, {1:date} una data (secondi Unix). **testo** viene mostrato in grassetto.
 * I testi sono sempre inseriti come testo semplice (mai come HTML).
 *
 * Il backend non scrive frasi ma marcatori ⟦chiave|arg1|arg2⟧ (vedi src/i18n.rs) che tm() traduce.
 */

const I18N = {
  BUILTIN: [
    { code: 'it', name: 'Italiano', english: 'Italian', dir: 'ltr' },
    { code: 'en', name: 'English', english: 'English', dir: 'ltr' },
    { code: 'fr', name: 'Français', english: 'French', dir: 'ltr' },
    { code: 'es', name: 'Español', english: 'Spanish', dir: 'ltr' },
    { code: 'de', name: 'Deutsch', english: 'German', dir: 'ltr' },
    { code: 'ru', name: 'Русский', english: 'Russian', dir: 'ltr' },
    { code: 'ar', name: 'العربية', english: 'Arabic', dir: 'rtl' },
    { code: 'zh', name: '中文（简体）', english: 'Chinese (Simplified)', dir: 'ltr' },
    { code: 'ja', name: '日本語', english: 'Japanese', dir: 'ltr' },
  ],
  code: 'it',
  dir: 'ltr',
  dict: {},      // lingua attiva
  en: {},        // riserva: inglese
  it: {},        // riserva: italiano (lingua di riferimento, sempre completa)
  custom: [],    // lingue caricate dall'utente [{code,name,english_name,dir,strings,xml}]
};

/* Analizza un file di lingua. Restituisce {code,name,english,dir,strings:{}} o lancia un errore. */
function parseLanguageXml(xml) {
  const doc = new DOMParser().parseFromString(xml, 'application/xml');
  if (doc.getElementsByTagName('parsererror').length) throw new Error(t('err.lang_xml', ''));
  const root = doc.documentElement;
  if (root.nodeName !== 'kripta-language') throw new Error(t('err.lang_root'));
  const strings = {};
  for (const s of root.getElementsByTagName('string')) strings[s.getAttribute('id')] = s.textContent;
  return {
    code: root.getAttribute('code') || '',
    name: root.getAttribute('name') || '',
    english: root.getAttribute('english-name') || root.getAttribute('name') || '',
    dir: root.getAttribute('dir') === 'rtl' ? 'rtl' : 'ltr',
    strings,
  };
}

async function fetchBuiltin(code) {
  const r = await fetch(`lang/${code}.xml`);
  if (!r.ok) throw new Error(`lang/${code}.xml`);
  return parseLanguageXml(await r.text());
}

/* Elenco delle lingue disponibili (incluse + caricate; una caricata sostituisce l'inclusa con lo stesso codice). */
function availableLanguages() {
  const map = new Map(I18N.BUILTIN.map((l) => [l.code, { ...l, custom: false }]));
  for (const c of I18N.custom) map.set(c.code, { code: c.code, name: c.name, english: c.english_name, dir: c.dir, custom: true, replaces: map.has(c.code) });
  return [...map.values()];
}

function detectLanguage() {
  const codes = availableLanguages().map((l) => l.code);
  for (const n of (navigator.languages || [navigator.language || ''])) {
    const lc = String(n);
    if (codes.includes(lc)) return lc;
    const base = lc.split('-')[0].toLowerCase();
    if (codes.includes(base)) return base;
  }
  return 'en';
}

async function loadLanguage(code) {
  if (!Object.keys(I18N.it).length) { try { I18N.it = (await fetchBuiltin('it')).strings; } catch (_) {} }
  if (!Object.keys(I18N.en).length) { try { I18N.en = (await fetchBuiltin('en')).strings; } catch (_) {} }
  const custom = I18N.custom.find((c) => c.code === code);
  let lang = null;
  try {
    lang = custom ? parseLanguageXml(custom.xml) : await fetchBuiltin(code);
  } catch (_) {
    lang = await fetchBuiltin('it').catch(() => ({ code: 'it', dir: 'ltr', strings: I18N.it }));
  }
  I18N.code = lang.code || code;
  I18N.dir = lang.dir;
  I18N.dict = lang.strings;
  document.documentElement.lang = I18N.code;
  document.documentElement.dir = I18N.dir;
  applyI18n(document);
}

/* Testo grezzo per una chiave (lingua attiva → inglese → italiano → chiave). */
function raw(key) {
  for (const d of [I18N.dict, I18N.en, I18N.it]) {
    const v = d[key];
    if (v != null && v !== '') return v;
  }
  return null;
}

function fmtDuration(sec) {
  sec = Math.max(0, Math.round(+sec || 0));
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  return h ? t('time.hm', h, m) : t('time.ms', m, s);
}

function fmtDate(unix) {
  if (!+unix) return '—';
  try { return new Date(+unix * 1000).toLocaleString(I18N.code); } catch (_) { return new Date(+unix * 1000).toLocaleString(); }
}

function fill(text, args) {
  return text.replace(/\{(\d+)(?::(size|dur|date))?\}/g, (_, n, f) => {
    const v = args[+n - 1];
    if (v == null) return '';
    if (f === 'size') return typeof fmtSize === 'function' ? fmtSize(+v) : String(v);
    if (f === 'dur') return fmtDuration(v);
    if (f === 'date') return fmtDate(v);
    return String(v);
  });
}

/* Traduce una chiave con parametri. */
function t(key, ...args) {
  const s = raw(key);
  return s == null ? key : fill(s, args);
}

/* Traduce i marcatori ⟦chiave|arg…⟧ presenti in un messaggio del backend. */
function tm(msg) {
  return String(msg ?? '').replace(/⟦([a-z0-9_.-]+)((?:\|[^⟧]*)?)⟧/g, (all, key, rest) => {
    // Nelle lingue RTL percorsi e nomi tecnici restano leggibili (isolamento LTR).
    const iso = (a) => (I18N.dir === 'rtl' && /[\\/:.]/.test(a) && !/⟦/.test(a) ? `\u2066${a}\u2069` : a);
    const args = rest ? rest.slice(1).split('|').map(tm).map(iso) : [];
    const s = raw(key);
    return s == null ? all : fill(s, args);
  });
}

/* Inserisce testo con **grassetto** senza usare HTML. */
function setRich(el, text) {
  el.replaceChildren();
  String(text).split('**').forEach((part, i) => {
    if (!part) return;
    if (i % 2) { const b = document.createElement('b'); b.textContent = part; el.append(b); } else el.append(document.createTextNode(part));
  });
}

function applyI18n(root) {
  root.querySelectorAll('[data-i18n]').forEach((el) => {
    const s = raw(el.dataset.i18n);
    if (s == null) return;
    if (el.hasAttribute('data-rich')) setRich(el, s); else el.textContent = s;
  });
  for (const [attr, prop] of [['data-i18n-title', 'title'], ['data-i18n-placeholder', 'placeholder'], ['data-i18n-aria', 'aria-label']]) {
    root.querySelectorAll(`[${attr}]`).forEach((el) => { const s = raw(el.getAttribute(attr)); if (s != null) el.setAttribute(prop, s); });
  }
  document.title = 'Kripta';
}

/* Crea il file XML di una lingua (modello per i traduttori). Le chiavi mancanti restano in inglese. */
function exportLanguageXml(code) {
  const lang = availableLanguages().find((l) => l.code === code) || { code, name: code, english: code, dir: 'ltr' };
  const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const keys = Object.keys(I18N.it);
  const lines = keys.map((k) => {
    const v = (code === I18N.code ? I18N.dict[k] : null) ?? I18N.en[k] ?? I18N.it[k];
    return `  <string id="${esc(k)}">${esc(v)}</string>`;
  });
  return `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<!-- Kripta language file. Translate the text of each <string>, keep the id attributes and the {1}, {2} placeholders.\n` +
    `     Change code, name, english-name and dir (ltr / rtl), then load it from Kripta: Settings > Language > Load language file. -->\n` +
    `<kripta-language format="1" code="${esc(lang.code)}" name="${esc(lang.name)}" english-name="${esc(lang.english)}" dir="${lang.dir}">\n` +
    lines.join('\n') + `\n</kripta-language>\n`;
}

/* Copertura di una lingua rispetto all'italiano (percentuale di chiavi tradotte). */
function coverage(strings) {
  const keys = Object.keys(I18N.it);
  if (!keys.length) return 100;
  return Math.round(100 * keys.filter((k) => strings[k]).length / keys.length);
}

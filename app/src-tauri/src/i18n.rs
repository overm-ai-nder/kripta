//! Messaggi traducibili del backend.
//!
//! Il backend (e il processo privilegiato, che gira separato e non conosce la
//! lingua scelta) non produce testo in una lingua precisa: produce marcatori
//! `⟦chiave⟧` o `⟦chiave|arg1|arg2⟧`, che l'interfaccia sostituisce con il testo
//! del file di lingua XML attivo (vedi `app/ui/i18n.js`). Gli errori di sistema
//! non previsti restano nel testo originale.
//!
//! Pochi testi mostrati direttamente dal sistema operativo (menu dell'icona,
//! richiesta di autorizzazione di macOS) vengono impostati dall'interfaccia con
//! [`set_ui_strings`] nella lingua corrente.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// Crea un marcatore: `m!("err.chiave")` oppure `m!("err.chiave", arg1, arg2)`.
#[macro_export]
macro_rules! m {
    ($k:literal) => {
        concat!("⟦", $k, "⟧").to_string()
    };
    ($k:literal, $($a:expr),+ $(,)?) => {
        $crate::i18n::marker($k, &[$(&$a as &dyn std::fmt::Display),+])
    };
}

/// Un marcatore usato come argomento di un altro verrebbe neutralizzato (`⟦` → `[`): questa
/// funzione lo rende testo semplice prima, usando i testi italiani se l'interfaccia non è attiva.
pub fn marker_text(s: &str) -> String {
    if s.contains('⟦') {
        render_cli(s)
    } else {
        s.to_string()
    }
}

pub fn marker(key: &str, args: &[&dyn std::fmt::Display]) -> String {
    let mut s = String::from("⟦");
    s.push_str(key);
    for a in args {
        s.push('|');
        // Gli argomenti non possono chiudere il marcatore né aggiungere argomenti.
        s.push_str(&a.to_string().replace('|', "¦").replace('⟦', "[").replace('⟧', "]"));
    }
    s.push('⟧');
    s
}

fn strings() -> &'static Mutex<HashMap<String, String>> {
    static S: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Testi nella lingua corrente per i pochi elementi disegnati dal sistema.
pub fn set_ui_strings(map: HashMap<String, String>) {
    *strings().lock().unwrap() = map;
}

/// Testo nella lingua corrente, o `fallback` se l'interfaccia non l'ha ancora impostato.
pub fn ui(key: &str, fallback: &str) -> String {
    strings().lock().unwrap().get(key).filter(|s| !s.trim().is_empty()).cloned().unwrap_or_else(|| fallback.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn markers() {
        assert_eq!(m!("err.x"), "⟦err.x⟧");
        assert_eq!(m!("err.y", 3, "a|b⟧"), "⟦err.y|3|a¦b]⟧");
    }
}

/// Testo italiano per la riga di comando: sostituisce i marcatori `⟦chiave|arg⟧` con i testi di
/// `lang/it.xml` (incluso nell'eseguibile), con `{1}`, `{2}`… come argomenti.
pub fn render_cli(s: &str) -> String {
    static IT: OnceLock<HashMap<String, String>> = OnceLock::new();
    let it = IT.get_or_init(|| {
        let xml = include_str!("../../ui/lang/it.xml");
        let mut m = HashMap::new();
        if let Ok(doc) = roxmltree::Document::parse(xml) {
            for n in doc.descendants().filter(|n| n.has_tag_name("string")) {
                if let Some(id) = n.attribute("id") {
                    m.insert(id.to_string(), n.text().unwrap_or("").replace("**", ""));
                }
            }
        }
        m
    });
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('⟦') {
        out.push_str(&rest[..start]);
        let after = &rest[start + '⟦'.len_utf8()..];
        let Some(end) = after.find('⟧') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let mut parts = after[..end].split('|');
        let key = parts.next().unwrap_or("");
        let args: Vec<&str> = parts.collect();
        let mut text = it.get(key).cloned().unwrap_or_else(|| key.to_string());
        for (i, a) in args.iter().enumerate() {
            for suffix in ["", ":size", ":dur", ":date"] {
                text = text.replace(&format!("{{{}{suffix}}}", i + 1), a);
            }
        }
        out.push_str(&text);
        rest = &after[end + '⟧'.len_utf8()..];
    }
    out.push_str(rest);
    out
}

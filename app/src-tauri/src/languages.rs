//! File di lingua XML caricati dall'utente.
//!
//! Le lingue incluse sono in `app/ui/lang/*.xml` (servite con l'interfaccia).
//! Quelle caricate dalle Impostazioni vengono validate qui e salvate nella
//! cartella dati dell'utente (`<dati app>/languages/<codice>.xml`); una lingua
//! caricata con lo stesso codice di una inclusa la sostituisce (correzioni).
//!
//! Formato:
//! ```xml
//! <kripta-language format="1" code="pt" name="Português" english-name="Portuguese" dir="ltr">
//!   <string id="home.title">Proteja os seus dados</string>
//! </kripta-language>
//! ```
//! I testi vengono sempre inseriti nell'interfaccia come testo semplice, mai come
//! HTML: un file di lingua non può eseguire codice.

use anyhow::{bail, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};

pub const MAX_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct LanguageInfo {
    pub code: String,
    pub name: String,
    pub english_name: String,
    pub dir: String,
    pub strings: usize,
    pub xml: String,
}

fn valid_code(c: &str) -> bool {
    // "it", "pt-BR", "zh-Hant", "fil"
    let mut parts = c.split('-');
    let base = parts.next().unwrap_or("");
    (2..=3).contains(&base.len())
        && base.chars().all(|ch| ch.is_ascii_lowercase())
        && parts.all(|p| (2..=8).contains(&p.len()) && p.chars().all(|ch| ch.is_ascii_alphanumeric()))
        && c.len() <= 16
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 80 && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c))
}

/// Valida il contenuto di un file di lingua.
pub fn parse(xml: &str) -> Result<LanguageInfo> {
    if xml.len() > MAX_BYTES {
        bail!(crate::m!("err.lang_too_big"));
    }
    let doc = roxmltree::Document::parse(xml).map_err(|e| anyhow::anyhow!(crate::m!("err.lang_xml", e)))?;
    let root = doc.root_element();
    if root.tag_name().name() != "kripta-language" {
        bail!(crate::m!("err.lang_root"));
    }
    if root.attribute("format").unwrap_or("1") != "1" {
        bail!(crate::m!("err.lang_format"));
    }
    let code = root.attribute("code").unwrap_or("").trim().to_string();
    if !valid_code(&code) {
        bail!(crate::m!("err.lang_code", code));
    }
    let name = root.attribute("name").unwrap_or("").trim().to_string();
    if name.is_empty() || name.chars().count() > 60 {
        bail!(crate::m!("err.lang_name"));
    }
    let dir = root.attribute("dir").unwrap_or("ltr").to_string();
    if dir != "ltr" && dir != "rtl" {
        bail!(crate::m!("err.lang_dir"));
    }
    let mut n = 0;
    for s in root.children().filter(|c| c.is_element()) {
        if s.tag_name().name() != "string" {
            bail!(crate::m!("err.lang_element", s.tag_name().name()));
        }
        let id = s.attribute("id").unwrap_or("");
        if !valid_id(id) {
            bail!(crate::m!("err.lang_id", id));
        }
        if s.children().any(|c| c.is_element()) {
            bail!(crate::m!("err.lang_markup", id));
        }
        n += 1;
    }
    if n == 0 {
        bail!(crate::m!("err.lang_empty"));
    }
    Ok(LanguageInfo {
        english_name: root.attribute("english-name").unwrap_or(&name).trim().to_string(),
        code,
        name,
        dir,
        strings: n,
        xml: xml.to_string(),
    })
}

pub fn list(dir: &Path) -> Vec<LanguageInfo> {
    let mut v: Vec<LanguageInfo> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().map(|x| x == "xml").unwrap_or(false))
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .filter_map(|x| parse(&x).ok())
        .collect();
    v.sort_by(|a, b| a.code.cmp(&b.code));
    v
}

pub fn install(dir: &Path, xml: &str) -> Result<LanguageInfo> {
    let info = parse(xml)?;
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join(format!("{}.xml", info.code)), xml)?;
    Ok(info)
}

pub fn remove(dir: &Path, code: &str) -> Result<()> {
    if !valid_code(code) {
        bail!(crate::m!("err.lang_code", code));
    }
    let p: PathBuf = dir.join(format!("{code}.xml"));
    if p.exists() {
        std::fs::remove_file(p)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation() {
        let ok = r#"<?xml version="1.0" encoding="UTF-8"?>
<kripta-language format="1" code="pt-BR" name="Português" english-name="Portuguese" dir="ltr">
  <string id="home.title">Proteja &amp; seus dados</string>
  <string id="app.settings">Configurações</string>
</kripta-language>"#;
        let l = parse(ok).unwrap();
        assert_eq!(l.code, "pt-BR");
        assert_eq!(l.strings, 2);
        assert!(parse(&ok.replace("pt-BR", "../x")).is_err());
        assert!(parse(&ok.replace("dir=\"ltr\"", "dir=\"up\"")).is_err());
        assert!(parse(&ok.replace("Configurações", "<b>x</b>")).is_err());
        assert!(parse(&ok.replace("kripta-language", "html")).is_err());
        assert!(parse("<kripta-language code=\"it\" name=\"x\"></kripta-language>").is_err());
        assert!(parse("not xml").is_err());
    }

    /// Tutte le lingue incluse sono valide e hanno le stesse chiavi dell'italiano.
    #[test]
    fn bundled_languages_complete() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ui/lang");
        let ids = |xml: &str| {
            let d = roxmltree::Document::parse(xml).unwrap();
            let v: std::collections::BTreeSet<String> = d
                .root_element()
                .children()
                .filter(|c| c.is_element())
                .map(|c| c.attribute("id").unwrap().to_string())
                .collect();
            v
        };
        let base = std::fs::read_to_string(dir.join("it.xml")).unwrap();
        let base_ids = ids(&base);
        for code in ["it", "en", "fr", "es", "de", "ru", "ar", "zh", "ja"] {
            let xml = std::fs::read_to_string(dir.join(format!("{code}.xml"))).unwrap();
            let l = parse(&xml).unwrap_or_else(|e| panic!("{code}: {e}"));
            assert_eq!(l.code, code);
            let these = ids(&xml);
            let missing: Vec<_> = base_ids.difference(&these).collect();
            let extra: Vec<_> = these.difference(&base_ids).collect();
            assert!(missing.is_empty() && extra.is_empty(), "{code}: mancanti {missing:?}, in più {extra:?}");
        }
    }
}

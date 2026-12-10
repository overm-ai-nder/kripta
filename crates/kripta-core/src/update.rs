//! Aggiornamenti automatici di Kripta (client e server): elenco firmato dei rilasci.
//!
//! Il sito pubblica `update/kripta.json` (versione, note, nome, dimensione e SHA-256 di ogni
//! pacchetto) e `update/kripta.json.sig`, la firma Ed25519 in base64 dei byte esatti del file JSON.
//! La firma è fatta con la **chiave dei rilasci** di Kripta, tenuta fuori dal repository; qui è
//! incorporata solo la chiave pubblica. Un aggiornamento si installa solo se:
//! * la firma dell'elenco è valida per la chiave incorporata;
//! * la versione è **più recente** di quella in uso (nessun ritorno a versioni vecchie);
//! * il pacchetto scaricato ha esattamente dimensione e SHA-256 dell'elenco.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const FORMAT: &str = "kripta-update/1";

/// Chiave pubblica dei rilasci di Kripta (Ed25519, base64).
pub const RELEASE_PUBLIC_KEY: &str = "2V8denXCADrL/Lylyx+4bWPNd7WbYNWU7x1PB4vVzeg=";

/// Tipi di pacchetto pubblicati (chiavi di `packages` nell'elenco).
pub mod kind {
    pub const MACOS_PKG: &str = "macos-pkg";
    pub const WINDOWS_NSIS: &str = "windows-nsis";
    pub const LINUX_DEB_AMD64: &str = "linux-deb-amd64";
    pub const LINUX_RPM_X86_64: &str = "linux-rpm-x86_64";
    pub const LINUX_APPIMAGE_AMD64: &str = "linux-appimage-amd64";
    pub const SERVER_DEB_ARM64: &str = "server-deb-arm64";
    /// Kit di apertura da copiare sulle chiavette (non è un aggiornamento).
    pub const OPEN_KIT: &str = "open-kit";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    pub file: String,
    pub url: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub format: String,
    pub version: String,
    /// Data di pubblicazione (AAAA-MM-GG).
    pub date: String,
    /// Note di rilascio per lingua ("it", "en", …).
    #[serde(default)]
    pub notes: BTreeMap<String, String>,
    pub packages: BTreeMap<String, Package>,
}

impl Manifest {
    /// Note nella lingua indicata, altrimenti in inglese o italiano.
    pub fn notes_for(&self, lang: &str) -> String {
        let short = lang.split(['-', '_']).next().unwrap_or("");
        [short, "en", "it"].iter().find_map(|l| self.notes.get(*l)).cloned().unwrap_or_default()
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum UpdateError {
    #[error("⟦err.upd_format⟧")]
    Format,
    #[error("⟦err.upd_signature⟧")]
    BadSignature,
    #[error("⟦err.upd_no_package⟧")]
    NoPackage,
}

/// "2.2.4" → [2, 2, 4]; parti non numeriche ignorate.
pub fn parse_version(s: &str) -> Vec<u32> {
    s.trim().trim_start_matches('v').split('.').map(|p| p.chars().take_while(|c| c.is_ascii_digit()).collect::<String>()).filter_map(|p| p.parse().ok()).collect()
}

/// `candidate` è più recente di `current`?
pub fn newer(candidate: &str, current: &str) -> bool {
    let (a, b) = (parse_version(candidate), parse_version(current));
    !a.is_empty() && a > b
}

/// Verifica la firma con la chiave dei rilasci incorporata e legge l'elenco.
pub fn verify(json: &[u8], sig_b64: &str) -> Result<Manifest, UpdateError> {
    verify_with(json, sig_b64, RELEASE_PUBLIC_KEY)
}

pub fn verify_with(json: &[u8], sig_b64: &str, public_b64: &str) -> Result<Manifest, UpdateError> {
    let pk = B64.decode(public_b64.trim()).map_err(|_| UpdateError::Format)?;
    let pk: [u8; 32] = pk.as_slice().try_into().map_err(|_| UpdateError::Format)?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| UpdateError::Format)?;
    let sig = B64.decode(sig_b64.trim()).map_err(|_| UpdateError::BadSignature)?;
    let sig = Signature::from_slice(&sig).map_err(|_| UpdateError::BadSignature)?;
    vk.verify_strict(json, &sig).map_err(|_| UpdateError::BadSignature)?;
    let m: Manifest = serde_json::from_slice(json).map_err(|_| UpdateError::Format)?;
    if m.format != FORMAT || parse_version(&m.version).is_empty() {
        return Err(UpdateError::Format);
    }
    for p in m.packages.values() {
        let name_ok = !p.file.is_empty() && !p.file.contains(['/', '\\']) && !p.file.starts_with('.');
        if !name_ok || !p.url.starts_with("https://") || p.sha256.len() != 64 || !p.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(UpdateError::Format);
        }
    }
    Ok(m)
}

/// Firma i byte dell'elenco (strumento di rilascio). Restituisce la firma in base64.
pub fn sign(json: &[u8], secret_b64: &str) -> Result<String, UpdateError> {
    let mut raw = B64.decode(secret_b64.trim()).map_err(|_| UpdateError::Format)?;
    let arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| UpdateError::Format)?;
    zeroize::Zeroize::zeroize(&mut raw);
    let sk = SigningKey::from_bytes(&arr);
    Ok(B64.encode(sk.sign(json).to_bytes()))
}

/// Chiave pubblica (base64) di una chiave privata dei rilasci.
pub fn public_of(secret_b64: &str) -> Result<String, UpdateError> {
    let raw = B64.decode(secret_b64.trim()).map_err(|_| UpdateError::Format)?;
    let arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| UpdateError::Format)?;
    Ok(B64.encode(SigningKey::from_bytes(&arr).verifying_key().to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(version: &str) -> Vec<u8> {
        let mut packages = BTreeMap::new();
        packages.insert(
            kind::MACOS_PKG.to_string(),
            Package { file: "Kripta-9.0.0.pkg".into(), url: "https://example.org/Kripta-9.0.0.pkg".into(), size: 3, sha256: "a".repeat(64) },
        );
        let m = Manifest { format: FORMAT.into(), version: version.into(), date: "2026-12-10".into(), notes: BTreeMap::new(), packages };
        serde_json::to_vec_pretty(&m).unwrap()
    }

    #[test]
    fn versions() {
        assert!(newer("2.2.4", "2.2.3"));
        assert!(newer("2.10.0", "2.9.9"));
        assert!(newer("3", "2.99"));
        assert!(!newer("2.2.3", "2.2.3"));
        assert!(!newer("2.2.2", "2.2.3"));
        assert!(!newer("", "2.2.3"));
        assert_eq!(parse_version("v2.2.4"), vec![2, 2, 4]);
    }

    #[test]
    fn sign_verify_tamper() {
        let (sk, pk) = crate::provision::generate_signing_keypair();
        assert_eq!(public_of(&sk).unwrap(), pk);
        let j = manifest("9.0.0");
        let sig = sign(&j, &sk).unwrap();
        let m = verify_with(&j, &sig, &pk).unwrap();
        assert_eq!(m.version, "9.0.0");
        // Un byte cambiato invalida la firma.
        let mut t = j.clone();
        let i = t.iter().position(|&b| b == b'9').unwrap();
        t[i] = b'8';
        assert_eq!(verify_with(&t, &sig, &pk).unwrap_err(), UpdateError::BadSignature);
        // Altra chiave.
        let (_, other) = crate::provision::generate_signing_keypair();
        assert_eq!(verify_with(&j, &sig, &other).unwrap_err(), UpdateError::BadSignature);
        // Nomi di file con percorsi rifiutati anche se firmati.
        let bad = String::from_utf8(j.clone()).unwrap().replace("\"Kripta-9.0.0.pkg\"", "\"../x.pkg\"").into_bytes();
        let s2 = sign(&bad, &sk).unwrap();
        assert_eq!(verify_with(&bad, &s2, &pk).unwrap_err(), UpdateError::Format);
    }

    #[test]
    fn embedded_key_is_valid() {
        let pk = B64.decode(RELEASE_PUBLIC_KEY).unwrap();
        assert_eq!(pk.len(), 32);
        VerifyingKey::from_bytes(&pk.try_into().unwrap()).unwrap();
    }
}

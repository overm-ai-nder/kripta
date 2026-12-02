//! Blocco "organizzazione" delle unità aziendali (Kripta 2.0, fase 4): 1 KiB all'offset 1536 del
//! dispositivo, subito dopo lo slot di ripristino, sempre nella zona riservata del header VeraCrypt.
//!
//! | offset rel. | dim. | contenuto                                                      |
//! |-------------|------|----------------------------------------------------------------|
//! | 0           | 8    | magic "KRIPTAO\x01"                                            |
//! | 8           | 16   | ID della chiave del server (SHA-256 della chiave pubblica)      |
//! | 24          | 1    | flag: bit 0 = contiene la password per lo sblocco automatico    |
//! | 25          | 1    | riservato                                                      |
//! | 26          | 2    | lunghezza del contenuto sigillato (LE)                         |
//! | 32          | ≤992 | `OrgSecret` in JSON sigillato per il server (crypto_box)        |
//!
//! Il contenuto sigillato può aprirlo **solo il server**: una postazione aziendale lo invia al
//! server (mTLS) che, se la postazione non è revocata, restituisce la password del volume
//! (sblocco automatico "online"). Su un PC estraneo il blocco è inutilizzabile. L'ID della
//! chiave in chiaro serve solo a riconoscere le unità della propria organizzazione.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use crypto_box::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const ORG_OFFSET: u64 = 1536;
pub const ORG_SIZE: usize = 1024;
pub const MAGIC: &[u8; 8] = b"KRIPTAO\x01";
const DATA: usize = 32;

/// Segreto sigillato per il server.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OrgSecret {
    pub version: u32,
    #[zeroize(skip)]
    pub volume_id: Uuid,
    pub organization: String,
    /// Password casuale del volume (presente solo con lo sblocco automatico).
    #[serde(default)]
    pub password: Option<String>,
    /// Keyfile del volume in base64 (profilo Massimo).
    #[serde(default)]
    pub keyfile: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgBlock {
    pub key_id: [u8; 16],
    pub auto_unlock: bool,
    pub sealed: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum OrgError {
    #[error("contenuto troppo grande per il blocco organizzazione")]
    TooLarge,
    #[error("errore di cifratura")]
    Crypto,
    #[error("contenuto sigillato non valido")]
    Format,
}

/// ID compatto della chiave pubblica del server.
pub fn key_id(pk: &PublicKey) -> [u8; 16] {
    let h = Sha256::digest(pk.as_bytes());
    h[..16].try_into().unwrap()
}

impl OrgBlock {
    pub fn seal(secret: &OrgSecret, pk: &PublicKey) -> Result<Self, OrgError> {
        let mut json = serde_json::to_vec(secret).map_err(|_| OrgError::Format)?;
        let sealed = pk.seal(&mut rand::rngs::OsRng, &json).map_err(|_| OrgError::Crypto);
        json.zeroize();
        let sealed = sealed?;
        if sealed.len() > ORG_SIZE - DATA {
            return Err(OrgError::TooLarge);
        }
        Ok(OrgBlock { key_id: key_id(pk), auto_unlock: secret.password.is_some(), sealed })
    }

    pub fn to_bytes(&self) -> [u8; ORG_SIZE] {
        let mut b = [0u8; ORG_SIZE];
        b[..8].copy_from_slice(MAGIC);
        b[8..24].copy_from_slice(&self.key_id);
        b[24] = self.auto_unlock as u8;
        b[26..28].copy_from_slice(&(self.sealed.len() as u16).to_le_bytes());
        b[DATA..DATA + self.sealed.len()].copy_from_slice(&self.sealed);
        b
    }

    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < ORG_SIZE || &b[..8] != MAGIC {
            return None;
        }
        let len = u16::from_le_bytes([b[26], b[27]]) as usize;
        if len == 0 || len > ORG_SIZE - DATA {
            return None;
        }
        Some(OrgBlock { key_id: b[8..24].try_into().ok()?, auto_unlock: b[24] & 1 == 1, sealed: b[DATA..DATA + len].to_vec() })
    }

    /// Appartiene all'organizzazione con questa chiave pubblica?
    pub fn belongs_to(&self, pk: &PublicKey) -> bool {
        self.key_id == key_id(pk)
    }

    pub fn sealed_b64(&self) -> String {
        B64.encode(&self.sealed)
    }
}

/// Lato server: apre il contenuto sigillato (base64).
pub fn open(sealed_b64: &str, sk: &SecretKey) -> Result<OrgSecret, OrgError> {
    let ct = B64.decode(sealed_b64.trim()).map_err(|_| OrgError::Format)?;
    let mut pt = sk.unseal(&ct).map_err(|_| OrgError::Crypto)?;
    let s = serde_json::from_slice(&pt).map_err(|_| OrgError::Format);
    pt.zeroize();
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::escrow::{generate_keypair, parse_public_key, parse_secret_key};

    #[test]
    fn roundtrip() {
        let (sk, pk) = generate_keypair();
        let (pk, sk) = (parse_public_key(&pk).unwrap(), parse_secret_key(&sk).unwrap());
        let id = Uuid::new_v4();
        let pw = crate::profile::generate_volume_password();
        let kf = B64.encode(&*crate::profile::generate_keyfile());
        let s = OrgSecret { version: 1, volume_id: id, organization: "ACME S.p.A.".into(), password: Some(pw.to_string()), keyfile: Some(kf.clone()) };
        let b = OrgBlock::seal(&s, &pk).unwrap();
        assert!(b.auto_unlock && b.belongs_to(&pk));
        let p = OrgBlock::parse(&b.to_bytes()).unwrap();
        assert_eq!(p, b);
        let o = open(&p.sealed_b64(), &sk).unwrap();
        assert_eq!((o.volume_id, o.password.as_deref(), o.keyfile.as_deref()), (id, Some(pw.as_str()), Some(kf.as_str())));
        let (_, other) = generate_keypair();
        assert!(!p.belongs_to(&parse_public_key(&other).unwrap()));
        assert!(OrgBlock::parse(&[0u8; ORG_SIZE]).is_none());
        // Solo appartenenza (sblocco automatico disattivato): nessuna password.
        let s = OrgSecret { version: 1, volume_id: id, organization: "ACME".into(), password: None, keyfile: None };
        assert!(!OrgBlock::seal(&s, &pk).unwrap().auto_unlock);
    }
}

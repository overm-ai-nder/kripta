//! Blocco "chiavette di sicurezza" (Kripta 2.0.2): 4 KiB all'offset 2560 del dispositivo, dopo lo
//! slot di ripristino e il blocco organizzazione, sempre nella zona riservata del header VeraCrypt
//! (byte 512..65535, che VeraCrypt non legge né modifica dopo la creazione del volume).
//!
//! | offset rel. | dim.  | contenuto                                  |
//! |-------------|-------|--------------------------------------------|
//! | 0           | 8     | magic "KRIPTAF\x01"                        |
//! | 8           | 4     | lunghezza del JSON (LE)                    |
//! | 12          | 4     | riservato (zero)                           |
//! | 16          | ≤4080 | [`FidoBlock`] in JSON                      |
//!
//! La chiavetta (FIDO2 con estensione `hmac-secret`, qualsiasi marca) è un modo **in alternativa
//! alla password** per aprire l'unità: la password del volume (ed eventuale keyfile) è cifrata con
//! una chiave derivata dal segreto che la chiavetta calcola solo dopo la verifica dell'utente
//! (PIN o impronta). Il segreto non lascia mai la chiavetta e non è memorizzato da nessuna parte;
//! sull'unità ci sono solo l'ID della credenziale (inutile senza la chiavetta) e il sale.
//!
//! Derivazione: `HKDF-SHA256(ikm = hmac-secret, salt = ID volume, info = "kripta-fido-v1")`,
//! cifratura ChaCha20-Poly1305 con dati associati `ID volume || ID credenziale`.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const FIDO_OFFSET: u64 = 2560;
pub const FIDO_SIZE: usize = 4096;
pub const MAGIC: &[u8; 8] = b"KRIPTAF\x01";
const DATA: usize = 16;
/// Chiavette registrabili per unità.
pub const MAX_KEYS: usize = 4;
/// Identificativo della "relying party" FIDO2 di Kripta.
pub const RP_ID: &str = "kripta.local";
const INFO: &[u8] = b"kripta-fido-v1";

/// Segreto aperto dalla chiavetta: ciò che serve a VeraCrypt.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct FidoSecret {
    #[serde(rename = "p")]
    pub password: String,
    /// Keyfile (profilo Massimo), base64.
    #[serde(rename = "k", default, skip_serializing_if = "Option::is_none")]
    pub keyfile: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FidoEntry {
    /// Identificativo breve (esadecimale) mostrato all'utente e usato per rimuovere la chiavetta.
    pub id: String,
    /// Nome scelto dall'utente (es. "YubiKey blu").
    pub label: String,
    pub created_unix: u64,
    /// ID della credenziale FIDO2 (base64).
    pub credential: String,
    pub nonce: String,
    pub wrapped: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FidoBlock {
    pub version: u32,
    /// Sale `hmac-secret` dell'unità (base64, 32 byte), uguale per tutte le chiavette registrate.
    pub salt: String,
    pub entries: Vec<FidoEntry>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FidoError {
    #[error("⟦err.fido_full⟧")]
    Full,
    #[error("⟦err.fido_block⟧")]
    Format,
    #[error("⟦err.fido_mismatch⟧")]
    Decrypt,
}

fn aead_key(vid: &Uuid, hmac_out: &[u8; 32]) -> LessSafeKey {
    let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, vid.as_bytes());
    let prk = salt.extract(hmac_out);
    let mut k = Zeroizing::new([0u8; 32]);
    prk.expand(&[INFO], ring::hkdf::HKDF_SHA256).and_then(|okm| okm.fill(k.as_mut())).expect("HKDF 32 byte");
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, k.as_ref()).expect("chiave 32 byte"))
}

fn aad(vid: &Uuid, credential: &[u8]) -> Vec<u8> {
    let mut a = vid.as_bytes().to_vec();
    a.extend_from_slice(credential);
    a
}

fn short_id(credential: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(&Sha256::digest(credential)[..4])
}

impl FidoBlock {
    /// Blocco nuovo (nessuna chiavetta), con sale casuale.
    pub fn new() -> Self {
        let mut salt = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        FidoBlock { version: 1, salt: B64.encode(salt), entries: vec![] }
    }

    pub fn salt_bytes(&self) -> Result<[u8; 32], FidoError> {
        B64.decode(&self.salt).ok().and_then(|v| v.try_into().ok()).ok_or(FidoError::Format)
    }

    pub fn credentials(&self) -> Vec<Vec<u8>> {
        self.entries.iter().filter_map(|e| B64.decode(&e.credential).ok()).collect()
    }

    pub fn parse(b: &[u8]) -> Option<FidoBlock> {
        if b.len() < DATA || &b[..8] != MAGIC {
            return None;
        }
        let len = u32::from_le_bytes(b[8..12].try_into().ok()?) as usize;
        if len == 0 || DATA + len > b.len().min(FIDO_SIZE) {
            return None;
        }
        let blk: FidoBlock = serde_json::from_slice(&b[DATA..DATA + len]).ok()?;
        (blk.version == 1 && blk.salt_bytes().is_ok()).then_some(blk)
    }

    /// 4096 byte da scrivere sul dispositivo; un blocco senza chiavette diventa tutto zero.
    pub fn to_bytes(&self) -> Result<Vec<u8>, FidoError> {
        let mut out = vec![0u8; FIDO_SIZE];
        if self.entries.is_empty() {
            return Ok(out);
        }
        let json = serde_json::to_vec(self).map_err(|_| FidoError::Format)?;
        if DATA + json.len() > FIDO_SIZE {
            return Err(FidoError::Full);
        }
        out[..8].copy_from_slice(MAGIC);
        out[8..12].copy_from_slice(&(json.len() as u32).to_le_bytes());
        out[DATA..DATA + json.len()].copy_from_slice(&json);
        Ok(out)
    }

    /// Aggiunge una chiavetta: `hmac_out` è il segreto che la chiavetta ha calcolato con il sale del blocco.
    pub fn add(&mut self, vid: &Uuid, credential: &[u8], hmac_out: &[u8; 32], label: &str, now: u64, secret: &FidoSecret) -> Result<&FidoEntry, FidoError> {
        let id = short_id(credential);
        self.entries.retain(|e| e.id != id); // stessa credenziale registrata di nuovo: sostituita
        if self.entries.len() >= MAX_KEYS {
            return Err(FidoError::Full);
        }
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let mut data = Zeroizing::new(serde_json::to_vec(secret).map_err(|_| FidoError::Format)?);
        aead_key(vid, hmac_out)
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad(vid, credential)), &mut *data)
            .map_err(|_| FidoError::Format)?;
        let label: String = label.trim().chars().filter(|c| !c.is_control()).take(48).collect();
        self.entries.push(FidoEntry {
            id,
            label,
            created_unix: now,
            credential: B64.encode(credential),
            nonce: B64.encode(nonce),
            wrapped: B64.encode(&*data),
        });
        // Il blocco deve stare nei 4 KiB riservati.
        if self.to_bytes().is_err() {
            self.entries.pop();
            return Err(FidoError::Full);
        }
        Ok(self.entries.last().unwrap())
    }

    pub fn remove(&mut self, id: &str) -> bool {
        let n = self.entries.len();
        self.entries.retain(|e| e.id != id);
        self.entries.len() != n
    }

    /// Apre il segreto con la credenziale usata dalla chiavetta e il relativo `hmac-secret`.
    pub fn open(&self, vid: &Uuid, credential: &[u8], hmac_out: &[u8; 32]) -> Result<FidoSecret, FidoError> {
        let cred = B64.encode(credential);
        let e = self.entries.iter().find(|e| e.credential == cred).ok_or(FidoError::Decrypt)?;
        let nonce: [u8; 12] = B64.decode(&e.nonce).ok().and_then(|v| v.try_into().ok()).ok_or(FidoError::Format)?;
        let mut data = Zeroizing::new(B64.decode(&e.wrapped).map_err(|_| FidoError::Format)?);
        let plain = aead_key(vid, hmac_out)
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad(vid, credential)), &mut *data)
            .map_err(|_| FidoError::Decrypt)?;
        serde_json::from_slice(plain).map_err(|_| FidoError::Format)
    }
}

impl Default for FidoBlock {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_add_open_remove() {
        let vid = Uuid::new_v4();
        let mut b = FidoBlock::new();
        assert_eq!(b.to_bytes().unwrap(), vec![0u8; FIDO_SIZE]);
        assert!(FidoBlock::parse(&b.to_bytes().unwrap()).is_none());
        let s = FidoSecret { password: "Password-Sicura-1".into(), keyfile: Some(B64.encode([7u8; 64])) };
        let (c1, h1) = (vec![1u8; 64], [9u8; 32]);
        let (c2, h2) = (vec![2u8; 200], [8u8; 32]);
        b.add(&vid, &c1, &h1, "YubiKey\nblu", 10, &s).unwrap();
        b.add(&vid, &c2, &h2, "Token2 Bio", 11, &s).unwrap();
        assert_eq!(b.entries[0].label, "YubiKeyblu");
        let p = FidoBlock::parse(&b.to_bytes().unwrap()).unwrap();
        assert_eq!(p, b);
        let o = p.open(&vid, &c2, &h2).unwrap();
        assert_eq!(o.password, "Password-Sicura-1");
        assert_eq!(o.keyfile, s.keyfile);
        // Segreto sbagliato, unità diversa o credenziale non registrata: rifiutati.
        assert_eq!(p.open(&vid, &c2, &h1).err(), Some(FidoError::Decrypt));
        assert_eq!(p.open(&Uuid::new_v4(), &c1, &h1).err(), Some(FidoError::Decrypt));
        assert_eq!(p.open(&vid, &[3u8; 64], &h1).err(), Some(FidoError::Decrypt));
        // Limite di chiavette.
        let mut q = p.clone();
        q.add(&vid, &[3u8; 64], &h1, "c", 1, &s).unwrap();
        q.add(&vid, &[4u8; 64], &h1, "d", 1, &s).unwrap();
        assert_eq!(q.add(&vid, &[5u8; 64], &h1, "e", 1, &s).err(), Some(FidoError::Full));
        // Rimozione; senza chiavette il blocco torna a zero.
        let mut r = p.clone();
        assert!(r.remove(&r.entries[0].id.clone()));
        assert!(!r.remove("nessuna"));
        assert!(r.remove(&r.entries[0].id.clone()));
        assert_eq!(r.to_bytes().unwrap(), vec![0u8; FIDO_SIZE]);
        // Dati casuali (unità vecchie): nessun blocco.
        let mut rnd = vec![0u8; FIDO_SIZE];
        rand::rngs::OsRng.fill_bytes(&mut rnd);
        assert!(FidoBlock::parse(&rnd).is_none());
    }
}

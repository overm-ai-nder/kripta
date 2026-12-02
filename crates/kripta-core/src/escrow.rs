//! Formato del deposito (escrow) della chiave di ripristino.
//!
//! Il client sigilla il record con la chiave pubblica X25519 del server Help Desk
//! (crypto_box "sealed box": X25519 + XSalsa20-Poly1305, mittente anonimo).
//! Solo chi possiede la chiave privata (il servizio Help Desk) può aprirlo:
//! né l'utente, né la rete, né un dump del database consentono di leggerlo.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
pub use crypto_box::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Contenuto sigillato (mai inviato in chiaro).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EscrowSecret {
    pub version: u32,
    #[zeroize(skip)]
    pub volume_id: Uuid,
    /// Chiave di ripristino in forma leggibile (123456-...).
    pub recovery_key: String,
    pub created_unix: u64,
}

/// Metadati in chiaro per la ricerca da parte dell'Help Desk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowMetadata {
    pub volume_id: Uuid,
    pub created_unix: u64,
    pub hostname: String,
    pub username: String,
    pub os: String,
    pub device_label: String,
    pub device_model: String,
    pub device_serial: String,
    pub device_size: u64,
    pub app_version: String,
}

/// Corpo della richiesta POST /api/v1/escrow.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowSubmission {
    pub metadata: EscrowMetadata,
    /// `EscrowSecret` in JSON, sigillato e codificato base64.
    pub sealed: String,
}

#[derive(Debug, thiserror::Error)]
pub enum EscrowError {
    #[error("chiave pubblica non valida")]
    BadPublicKey,
    #[error("chiave privata non valida")]
    BadSecretKey,
    #[error("errore di cifratura")]
    Crypto,
    #[error("contenuto sigillato non valido")]
    Format,
}

pub fn parse_public_key(b64: &str) -> Result<PublicKey, EscrowError> {
    let bytes = B64.decode(b64.trim()).map_err(|_| EscrowError::BadPublicKey)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| EscrowError::BadPublicKey)?;
    Ok(PublicKey::from(arr))
}

pub fn parse_secret_key(b64: &str) -> Result<SecretKey, EscrowError> {
    let mut bytes = B64.decode(b64.trim()).map_err(|_| EscrowError::BadSecretKey)?;
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| EscrowError::BadSecretKey)?;
    bytes.zeroize();
    Ok(SecretKey::from(arr))
}

/// Genera una coppia di chiavi (privata, pubblica) in base64.
pub fn generate_keypair() -> (String, String) {
    let sk = SecretKey::generate(&mut rand::rngs::OsRng);
    let pk = sk.public_key();
    (B64.encode(sk.to_bytes()), B64.encode(pk.as_bytes()))
}

pub fn seal(secret: &EscrowSecret, pk: &PublicKey) -> Result<String, EscrowError> {
    let mut json = serde_json::to_vec(secret).map_err(|_| EscrowError::Format)?;
    let sealed = pk.seal(&mut rand::rngs::OsRng, &json).map_err(|_| EscrowError::Crypto)?;
    json.zeroize();
    Ok(B64.encode(sealed))
}

pub fn unseal(sealed_b64: &str, sk: &SecretKey) -> Result<EscrowSecret, EscrowError> {
    let ct = B64.decode(sealed_b64.trim()).map_err(|_| EscrowError::Format)?;
    let mut pt = sk.unseal(&ct).map_err(|_| EscrowError::Crypto)?;
    let s = serde_json::from_slice(&pt).map_err(|_| EscrowError::Format);
    pt.zeroize();
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn seal_roundtrip() {
        let (sk, pk) = generate_keypair();
        let id = Uuid::new_v4();
        let s = EscrowSecret { version: 1, volume_id: id, recovery_key: "1-2".into(), created_unix: 7 };
        let sealed = seal(&s, &parse_public_key(&pk).unwrap()).unwrap();
        let o = unseal(&sealed, &parse_secret_key(&sk).unwrap()).unwrap();
        assert_eq!(o.volume_id, id);
        assert_eq!(o.recovery_key, "1-2");
        let (sk2, _) = generate_keypair();
        assert!(unseal(&sealed, &parse_secret_key(&sk2).unwrap()).is_err());
    }
}

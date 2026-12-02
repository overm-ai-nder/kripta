//! Pacchetto di configurazione firmato (`.kripta-config`).
//!
//! L'IT firma la configurazione client (`kripta.toml`) con una chiave Ed25519
//! generata sul server (`kripta-escrow keygen-sign`) e la distribuisce agli
//! utenti, che la importano da soli dalle Impostazioni di Kripta.
//!
//! Il file è un JSON:
//! ```json
//! { "format": "kripta-config/1", "issued_unix": 1762970000, "organization": "ACME",
//!   "config": "<testo TOML>", "signer": "<chiave pubblica Ed25519 base64>",
//!   "signature": "<firma Ed25519 base64>" }
//! ```
//! La firma copre `format`, `issued_unix`, `organization` e `config` (vedi
//! [`signed_message`]): nessun campo può essere modificato senza invalidarla.
//!
//! Fiducia nella chiave del firmatario (decisa dall'applicazione):
//! * chiavi incorporate nella build (`KRIPTA_PROVISIONING_KEYS`): solo quelle;
//! * altrimenti la prima importazione mostra l'impronta della chiave, che l'utente
//!   confronta con quella comunicata dall'Help Desk; da quel momento gli
//!   aggiornamenti devono essere firmati dalla stessa chiave.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const FORMAT: &str = "kripta-config/1";
/// Dimensione massima accettata di un pacchetto (evita file enormi o malevoli).
pub const MAX_PACKAGE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedConfig {
    pub format: String,
    pub issued_unix: u64,
    #[serde(default)]
    pub organization: String,
    pub config: String,
    pub signer: String,
    pub signature: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProvisionError {
    #[error("⟦err.cfg_format⟧")]
    Format,
    #[error("⟦err.cfg_too_big⟧")]
    TooBig,
    #[error("⟦err.cfg_bad_key⟧")]
    BadKey,
    #[error("⟦err.cfg_bad_signature⟧")]
    BadSignature,
}

fn signed_message(format: &str, issued_unix: u64, organization: &str, config: &str) -> Vec<u8> {
    // Campi separati da NUL e con lunghezza esplicita: nessuna ambiguità di concatenazione.
    let mut m = Vec::with_capacity(config.len() + 128);
    for part in [format.as_bytes(), issued_unix.to_string().as_bytes(), organization.as_bytes(), config.as_bytes()] {
        m.extend_from_slice(&(part.len() as u64).to_be_bytes());
        m.extend_from_slice(part);
        m.push(0);
    }
    m
}

pub fn parse_verifying_key(b64: &str) -> Result<VerifyingKey, ProvisionError> {
    let bytes = B64.decode(b64.trim()).map_err(|_| ProvisionError::BadKey)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| ProvisionError::BadKey)?;
    VerifyingKey::from_bytes(&arr).map_err(|_| ProvisionError::BadKey)
}

/// Impronta leggibile della chiave pubblica (SHA-256, primi 16 byte, gruppi di 4 cifre esadecimali).
pub fn fingerprint(signer_b64: &str) -> String {
    let raw = B64.decode(signer_b64.trim()).unwrap_or_default();
    let h = Sha256::digest(&raw);
    h[..16].chunks(2).map(|c| format!("{:02X}{:02X}", c[0], c[1])).collect::<Vec<_>>().join(" ")
}

/// Genera una coppia di chiavi di firma (privata, pubblica) in base64.
pub fn generate_signing_keypair() -> (String, String) {
    let sk = SigningKey::generate(&mut rand::rngs::OsRng);
    (B64.encode(sk.to_bytes()), B64.encode(sk.verifying_key().to_bytes()))
}

/// Firma il testo TOML della configurazione client.
pub fn sign(config_toml: &str, organization: &str, issued_unix: u64, signing_key_b64: &str) -> Result<SignedConfig, ProvisionError> {
    let mut bytes = B64.decode(signing_key_b64.trim()).map_err(|_| ProvisionError::BadKey)?;
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| ProvisionError::BadKey)?;
    zeroize::Zeroize::zeroize(&mut bytes);
    let sk = SigningKey::from_bytes(&arr);
    let sig = sk.sign(&signed_message(FORMAT, issued_unix, organization, config_toml));
    Ok(SignedConfig {
        format: FORMAT.into(),
        issued_unix,
        organization: organization.into(),
        config: config_toml.into(),
        signer: B64.encode(sk.verifying_key().to_bytes()),
        signature: B64.encode(sig.to_bytes()),
    })
}

impl SignedConfig {
    /// Legge il pacchetto e ne verifica la firma rispetto alla chiave che contiene.
    /// La decisione se fidarsi di quella chiave spetta al chiamante.
    pub fn parse_and_verify(data: &[u8]) -> Result<Self, ProvisionError> {
        if data.len() > MAX_PACKAGE_BYTES {
            return Err(ProvisionError::TooBig);
        }
        let s: SignedConfig = serde_json::from_slice(data).map_err(|_| ProvisionError::Format)?;
        if s.format != FORMAT {
            return Err(ProvisionError::Format);
        }
        let vk = parse_verifying_key(&s.signer)?;
        let sig_bytes = B64.decode(s.signature.trim()).map_err(|_| ProvisionError::BadSignature)?;
        let sig = Signature::from_slice(&sig_bytes).map_err(|_| ProvisionError::BadSignature)?;
        vk.verify_strict(&signed_message(&s.format, s.issued_unix, &s.organization, &s.config), &sig)
            .map_err(|_| ProvisionError::BadSignature)?;
        Ok(s)
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.signer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_tamper() {
        let (sk, pk) = generate_signing_keypair();
        let s = sign("server_url = \"https://x\"\n", "ACME", 1000, &sk).unwrap();
        assert_eq!(s.signer, pk);
        let json = serde_json::to_vec(&s).unwrap();
        let p = SignedConfig::parse_and_verify(&json).unwrap();
        assert_eq!(p.config, s.config);
        assert_eq!(p.fingerprint().len(), 39);

        // Modifica della configurazione → firma non valida.
        let mut t = s.clone();
        t.config = "server_url = \"https://evil\"\n".into();
        assert_eq!(SignedConfig::parse_and_verify(&serde_json::to_vec(&t).unwrap()).unwrap_err(), ProvisionError::BadSignature);
        // Modifica dell'organizzazione o della data → firma non valida.
        let mut t = s.clone();
        t.organization = "EVIL".into();
        assert!(SignedConfig::parse_and_verify(&serde_json::to_vec(&t).unwrap()).is_err());
        let mut t = s.clone();
        t.issued_unix += 1;
        assert!(SignedConfig::parse_and_verify(&serde_json::to_vec(&t).unwrap()).is_err());
        // Sostituzione del firmatario → firma non valida.
        let (_, pk2) = generate_signing_keypair();
        let mut t = s;
        t.signer = pk2;
        assert!(SignedConfig::parse_and_verify(&serde_json::to_vec(&t).unwrap()).is_err());
        // Formato non riconosciuto.
        assert_eq!(SignedConfig::parse_and_verify(b"{}").unwrap_err(), ProvisionError::Format);
    }
}

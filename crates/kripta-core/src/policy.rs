//! Criteri di protezione USB delle postazioni.
//!
//! * **Aziendale:** decisi sull'amministrazione del server (console › Criteri), inclusi nel file
//!   `.kripta-config` e poi aggiornati dal server come **pacchetto firmato** con la stessa chiave
//!   Ed25519 dei file di configurazione (già fidata dalla postazione). Il processo privilegiato
//!   verifica la firma, rifiuta pacchetti più vecchi di quello installato e applica i criteri:
//!   l'utente non può modificarli.
//! * **Personale:** scelti dall'utente nelle Impostazioni (applicati dal processo privilegiato).

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};

pub const FORMAT: &str = "kripta-policy/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AvAction {
    /// Avvisa l'utente (e l'amministrazione) ma lascia l'unità montata.
    #[default]
    Warn,
    /// Avvisa ed espelle l'unità.
    Eject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Blocca AutoRun/AutoPlay e l'apertura automatica dei supporti.
    #[serde(default = "yes")]
    pub block_autorun: bool,
    /// Blocca i nuovi dispositivi di input (tastiere USB "BadUSB" che digitano comandi).
    #[serde(default)]
    pub block_new_hid: bool,
    /// Controllo antivirus rapido delle unità rimovibili all'inserimento e dopo lo sblocco.
    #[serde(default = "yes")]
    pub av_scan: bool,
    #[serde(default)]
    pub av_action: AvAction,
    /// Profilo di cifratura delle nuove unità (fase 4). Nella postazione aziendale è deciso
    /// dall'azienda e bloccato; in quella personale lo sceglie l'utente.
    #[serde(default)]
    pub encryption_profile: crate::profile::Profile,
    /// Aziendale: le nuove unità hanno una password casuale e si sbloccano da sole sui PC
    /// dell'azienda, chiedendo la password al server (con cache offline).
    #[serde(default)]
    pub auto_unlock: bool,
    /// Giorni di validità della cache offline dello sblocco automatico (0 = solo online).
    #[serde(default = "seven")]
    pub unlock_cache_days: u32,
    /// Aziendale: scrittura consentita solo sulle unità cifrate dell'organizzazione; le altre
    /// unità USB (e le unità Kripta di altri) sono in sola lettura.
    #[serde(default)]
    pub company_usb_only: bool,
}

fn yes() -> bool {
    true
}
fn seven() -> u32 {
    7
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            block_autorun: true,
            block_new_hid: false,
            av_scan: true,
            av_action: AvAction::Warn,
            encryption_profile: crate::profile::Profile::Standard,
            auto_unlock: false,
            unlock_cache_days: 7,
            company_usb_only: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPolicy {
    pub format: String,
    pub issued_unix: u64,
    pub organization: String,
    pub policy: Policy,
    pub signer: String,
    pub signature: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("⟦err.policy_format⟧")]
    Format,
    #[error("⟦err.policy_signature⟧")]
    BadSignature,
}

fn message(issued_unix: u64, organization: &str, policy: &Policy) -> Vec<u8> {
    let body = serde_json::to_string(policy).unwrap_or_default();
    let mut m = Vec::new();
    for part in [FORMAT.as_bytes(), issued_unix.to_string().as_bytes(), organization.as_bytes(), body.as_bytes()] {
        m.extend_from_slice(&(part.len() as u64).to_be_bytes());
        m.extend_from_slice(part);
        m.push(0);
    }
    m
}

pub fn sign(policy: &Policy, organization: &str, issued_unix: u64, signing_key_b64: &str) -> Result<SignedPolicy, PolicyError> {
    let bytes = B64.decode(signing_key_b64.trim()).map_err(|_| PolicyError::Format)?;
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| PolicyError::Format)?;
    let sk = SigningKey::from_bytes(&arr);
    let sig = sk.sign(&message(issued_unix, organization, policy));
    Ok(SignedPolicy {
        format: FORMAT.into(),
        issued_unix,
        organization: organization.into(),
        policy: policy.clone(),
        signer: B64.encode(sk.verifying_key().to_bytes()),
        signature: B64.encode(sig.to_bytes()),
    })
}

impl SignedPolicy {
    /// Verifica la firma rispetto alla chiave contenuta; il chiamante decide se fidarsi della chiave.
    pub fn verify(&self) -> Result<(), PolicyError> {
        if self.format != FORMAT {
            return Err(PolicyError::Format);
        }
        let vk = crate::provision::parse_verifying_key(&self.signer).map_err(|_| PolicyError::Format)?;
        let sig = Signature::from_slice(&B64.decode(self.signature.trim()).map_err(|_| PolicyError::BadSignature)?)
            .map_err(|_| PolicyError::BadSignature)?;
        vk.verify_strict(&message(self.issued_unix, &self.organization, &self.policy), &sig).map_err(|_| PolicyError::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sign_verify_tamper() {
        let (sk, pk) = crate::provision::generate_signing_keypair();
        let p = Policy { block_new_hid: true, av_action: AvAction::Eject, ..Default::default() };
        let s = sign(&p, "ACME", 10, &sk).unwrap();
        assert_eq!(s.signer, pk);
        s.verify().unwrap();
        let mut t = s.clone();
        t.policy.block_autorun = false;
        assert_eq!(t.verify().unwrap_err(), PolicyError::BadSignature);
        let mut t = s.clone();
        t.issued_unix = 11;
        assert!(t.verify().is_err());
        // Criteri mancanti nel JSON → valori predefiniti sicuri.
        let d: Policy = serde_json::from_str("{}").unwrap();
        assert!(d.block_autorun && d.av_scan && !d.block_new_hid);
        assert_eq!(d, Policy::default());
        let p = Policy { encryption_profile: crate::profile::Profile::Massimo, auto_unlock: true, company_usb_only: true, ..Default::default() };
        let s = sign(&p, "ACME", 12, &sk).unwrap();
        s.verify().unwrap();
        let mut t = s.clone();
        t.policy.encryption_profile = crate::profile::Profile::Standard;
        assert!(t.verify().is_err());
    }
}

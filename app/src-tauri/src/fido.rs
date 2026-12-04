//! Chiavette di sicurezza FIDO2 (qualsiasi marca: YubiKey, Feitian, Token2, Nitrokey, SoloKeys,
//! Google Titan, Kensington…), usate in alternativa alla password per aprire un'unità.
//!
//! Requisiti della chiavetta: CTAP2 con estensione `hmac-secret` e **verifica dell'utente** (PIN
//! impostato oppure impronta registrata). Il solo tocco non basta: il segreto calcolato senza
//! verifica è diverso (`CredRandomWithoutUV`) e non apre l'unità.
//!
//! Il dialogo avviene nel processo privilegiato (accesso HID diretto anche su Windows, dove dal
//! 2019 solo gli amministratori possono parlare con le chiavette FIDO, e su Linux senza regole udev).

use anyhow::{bail, Context, Result};
use serde::Serialize;
use zeroize::Zeroizing;


#[derive(Debug, Clone, Serialize, Default)]
pub struct KeyInfo {
    /// Nome del prodotto riportato dal dispositivo.
    pub product: String,
    /// Supporta l'estensione `hmac-secret` (indispensabile).
    pub hmac_secret: bool,
    /// PIN impostato sulla chiavetta.
    pub pin_set: bool,
    /// Verifica integrata disponibile senza PIN (impronta registrata).
    pub builtin_uv: bool,
    /// Sensore biometrico presente (anche se nessuna impronta è registrata).
    pub biometric: bool,
}

/// Operazioni FIDO2 usate da Kripta (implementazione reale: [`open`]; nei test: autenticatore software).
pub trait Authenticator {
    fn info(&self) -> &KeyInfo;
    /// Crea una credenziale non residente (nessuno spazio occupato sulla chiavetta) con `hmac-secret`.
    fn register(&self, user_id: &[u8], user_name: &str, pin: Option<&str>) -> Result<Vec<u8>>;
    /// Calcola `hmac-secret(salt)` con la prima credenziale riconosciuta. Restituisce la credenziale usata.
    fn derive(&self, credentials: &[Vec<u8>], salt: &[u8; 32], pin: Option<&str>) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)>;
}

/// Chiavetta collegata (una sola).
pub fn open() -> Result<Box<dyn Authenticator>> {
    real::open()
}

/// Elenco delle chiavette collegate (per l'interfaccia), senza aprirle.
pub fn list() -> Vec<KeyInfo> {
    real::list()
}

mod real {
    use super::*;
    use ctap_hid_fido2::fidokey::get_assertion::get_assertion_params::Extension as Gext;
    use ctap_hid_fido2::fidokey::make_credential::make_credential_params::Extension as Mext;
    use ctap_hid_fido2::fidokey::{GetAssertionArgsBuilder, MakeCredentialArgsBuilder};
    use ctap_hid_fido2::public_key_credential_user_entity::PublicKeyCredentialUserEntity;
    use ctap_hid_fido2::{FidoKeyHid, FidoKeyHidFactory, LibCfg};
    use kripta_core::fidoblock::RP_ID;
    use rand::RngCore;

    fn cfg() -> LibCfg {
        let mut c = LibCfg::init();
        // Nessun messaggio su stdout: nel processo privilegiato stdout può essere il canale del protocollo.
        c.enable_keep_alive_msg = false;
        c.keep_alive_msg = String::new();
        c.enable_log = false;
        c
    }

    /// La libreria HID può andare in panico se il sottosistema non è disponibile: errore normale.
    fn guarded<T>(f: impl FnOnce() -> Result<T> + std::panic::UnwindSafe) -> Result<T> {
        std::panic::catch_unwind(f).unwrap_or_else(|_| bail!(m!("err.fido_hid")))
    }

    pub fn list() -> Vec<KeyInfo> {
        guarded(|| {
            Ok(ctap_hid_fido2::get_fidokey_devices()
                .into_iter()
                .map(|d| KeyInfo { product: d.product_string.clone(), ..Default::default() })
                .collect())
        })
        .unwrap_or_default()
    }

    pub struct Real {
        dev: FidoKeyHid,
        info: KeyInfo,
    }

    pub fn open() -> Result<Box<dyn Authenticator>> {
        guarded(|| {
            let devs = ctap_hid_fido2::get_fidokey_devices();
            match devs.len() {
                0 => bail!(m!("err.fido_none")),
                1 => {}
                _ => bail!(m!("err.fido_many")),
            }
            let d = &devs[0];
            let dev = FidoKeyHidFactory::create(&cfg()).context(m!("err.fido_none"))?;
            let gi = dev.get_info().map_err(|e| anyhow::anyhow!(m!("err.fido_comm", e.to_string())))?;
            let opt = |name: &str| gi.options.iter().find(|(k, _)| k == name).map(|(_, v)| *v);
            let info = KeyInfo {
                product: d.product_string.clone(),
                hmac_secret: gi.extensions.iter().any(|e| e == "hmac-secret"),
                pin_set: opt("clientPin") == Some(true),
                builtin_uv: opt("uv") == Some(true),
                biometric: opt("bioEnroll").is_some() || opt("userVerificationMgmtPreview").is_some(),
            };
            Ok(Box::new(Real { dev, info }) as Box<dyn Authenticator>)
        })
    }

    /// PIN se fornito, altrimenti verifica integrata (impronta); senza nessuna delle due: errore.
    fn check_uv<'a>(info: &KeyInfo, pin: Option<&'a str>) -> Result<Option<&'a str>> {
        if !info.hmac_secret {
            bail!(m!("err.fido_no_hmac"));
        }
        let pin = pin.filter(|p| !p.is_empty());
        if pin.is_some() {
            if !info.pin_set {
                bail!(m!("err.fido_no_pin"));
            }
            return Ok(pin);
        }
        if info.builtin_uv {
            return Ok(None);
        }
        if info.pin_set {
            bail!(m!("err.fido_pin_needed"));
        }
        bail!(m!("err.fido_no_pin"))
    }

    /// Errori CTAP comuni → messaggi comprensibili.
    fn ctap_err(e: anyhow::Error) -> anyhow::Error {
        let s = format!("{e:#}");
        let l = s.to_ascii_lowercase();
        if l.contains("pin_invalid") || l.contains("0x31") {
            anyhow::anyhow!(m!("err.fido_pin_wrong"))
        } else if l.contains("pin_blocked") || l.contains("pin_auth_blocked") || l.contains("0x32") || l.contains("0x34") {
            anyhow::anyhow!(m!("err.fido_pin_blocked"))
        } else if l.contains("no_credentials") || l.contains("0x2e") {
            anyhow::anyhow!(m!("err.fido_unknown_key"))
        } else if l.contains("uv_blocked") || l.contains("uv_invalid") || l.contains("0x3c") || l.contains("0x3f") || l.contains("puat_required") || l.contains("0x36") {
            anyhow::anyhow!(m!("err.fido_pin_needed"))
        } else if l.contains("timeout") || l.contains("action_timeout") || l.contains("0x3a") || l.contains("operation_denied") || l.contains("0x27") {
            anyhow::anyhow!(m!("err.fido_timeout"))
        } else {
            anyhow::anyhow!(m!("err.fido_comm", s))
        }
    }

    impl Authenticator for Real {
        fn info(&self) -> &KeyInfo {
            &self.info
        }

        fn register(&self, user_id: &[u8], user_name: &str, pin: Option<&str>) -> Result<Vec<u8>> {
            let pin = check_uv(&self.info, pin)?;
            let mut challenge = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut challenge);
            let user = PublicKeyCredentialUserEntity::new(Some(user_id), Some(user_name), Some("Kripta"));
            let ext = [Mext::HmacSecret(Some(true))];
            let mut b = MakeCredentialArgsBuilder::new(RP_ID, &challenge).extensions(&ext).user_entity(&user);
            if let Some(p) = pin {
                b = b.pin(p);
            }
            let att = self.dev.make_credential_with_args(&b.build()).map_err(ctap_err)?;
            if !att.flags.user_verified_result {
                bail!(m!("err.fido_no_uv"));
            }
            let id = att.credential_descriptor.id.clone();
            if id.is_empty() {
                bail!(m!("err.fido_comm", "credential id"));
            }
            Ok(id)
        }

        fn derive(&self, credentials: &[Vec<u8>], salt: &[u8; 32], pin: Option<&str>) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
            let pin = check_uv(&self.info, pin)?;
            let mut challenge = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut challenge);
            let ext = [Gext::HmacSecret(Some(*salt))];
            let mut b = GetAssertionArgsBuilder::new(RP_ID, &challenge).extensions(&ext);
            for c in credentials {
                b = b.add_credential_id(c);
            }
            if let Some(p) = pin {
                b = b.pin(p);
            }
            let asss = self.dev.get_assertion_with_args(&b.build()).map_err(ctap_err)?;
            let a = asss.into_iter().next().context(m!("err.fido_unknown_key"))?;
            if !a.flags.user_verified_result {
                bail!(m!("err.fido_no_uv"));
            }
            let out = a
                .extensions
                .iter()
                .find_map(|e| match e {
                    Gext::HmacSecret(Some(o)) => Some(*o),
                    _ => None,
                })
                .context(m!("err.fido_no_hmac"))?;
            // Con una sola credenziale nella lista alcune chiavette omettono l'ID nella risposta.
            let used = if a.credential_id.is_empty() && credentials.len() == 1 { credentials[0].clone() } else { a.credential_id };
            Ok((used, Zeroizing::new(out)))
        }
    }
}

#[cfg(test)]
pub mod soft {
    //! Autenticatore software per i test (stessa semantica di `hmac-secret` con verifica utente).
    use super::*;
    use sha2::{Digest, Sha256};
    use std::cell::RefCell;

    pub struct Soft {
        secret: [u8; 32],
        pin: Option<String>,
        info: KeyInfo,
        creds: RefCell<Vec<Vec<u8>>>,
    }

    impl Soft {
        /// `pin`: None = chiavetta con impronta (verifica integrata).
        pub fn new(seed: u8, pin: Option<&str>) -> Self {
            Soft {
                secret: [seed; 32],
                pin: pin.map(str::to_string),
                info: KeyInfo { product: format!("Soft {seed}"), hmac_secret: true, pin_set: pin.is_some(), builtin_uv: pin.is_none(), ..Default::default() },
                creds: RefCell::new(vec![]),
            }
        }
        fn check(&self, pin: Option<&str>) -> Result<()> {
            match (&self.pin, pin.filter(|p| !p.is_empty())) {
                (Some(want), Some(got)) if want == got => Ok(()),
                (Some(_), Some(_)) => bail!(m!("err.fido_pin_wrong")),
                (Some(_), None) => bail!(m!("err.fido_pin_needed")),
                (None, _) => Ok(()),
            }
        }
    }

    impl Authenticator for Soft {
        fn info(&self) -> &KeyInfo {
            &self.info
        }
        fn register(&self, _: &[u8], _: &str, pin: Option<&str>) -> Result<Vec<u8>> {
            self.check(pin)?;
            let c = rand::random::<[u8; 32]>().to_vec();
            self.creds.borrow_mut().push(c.clone());
            Ok(c)
        }
        fn derive(&self, credentials: &[Vec<u8>], salt: &[u8; 32], pin: Option<&str>) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
            self.check(pin)?;
            let mine = self.creds.borrow();
            let c = credentials.iter().find(|c| mine.contains(c)).context(m!("err.fido_unknown_key"))?;
            let k: [u8; 32] = Sha256::new().chain_update(self.secret).chain_update(c).chain_update(salt).finalize().into();
            Ok((c.clone(), Zeroizing::new(k)))
        }
    }
}

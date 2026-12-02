//! Ruolo dell'installazione, scelto una volta sola (al primo avvio o con `kripta setup`):
//!
//! * **Server** — archivio delle chiavi e registrazione delle postazioni (`kripta server …`).
//! * **Client personale** — nessun server: la chiave di ripristino viene mostrata all'utente, che la
//!   custodisce a proprio rischio.
//! * **Client aziendale** — configurazione firmata dell'Help Desk; le chiavi vanno al server aziendale.
//!
//! Il file `role.toml` sta nella cartella di sistema (scrivibile solo dagli amministratori) ed è
//! modificato solo dal processo privilegiato, con queste regole:
//! * nessun ruolo → qualsiasi ruolo;
//! * client personale → client aziendale solo importando una configurazione firmata;
//! * client aziendale → nessun cambiamento dall'interfaccia (né l'utente né il servizio possono
//!   tornare alla modalità personale per ottenere le chiavi in chiaro);
//! * client ↔ server → solo da riga di comando come amministratore (`kripta setup --reset`).

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Client,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Personal,
    Enterprise,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleInfo {
    pub role: Role,
    /// Solo per il ruolo client.
    #[serde(default)]
    pub mode: Option<Mode>,
    #[serde(default)]
    pub set_unix: u64,
}

impl RoleInfo {
    pub fn is_personal(&self) -> bool {
        self.role == Role::Client && self.mode == Some(Mode::Personal)
    }
    pub fn is_enterprise(&self) -> bool {
        self.role == Role::Client && self.mode == Some(Mode::Enterprise)
    }
}

pub fn path() -> PathBuf {
    crate::config::dir().join("role.toml")
}

/// Ruolo attuale. Un'installazione 1.x con configurazione aziendale e senza `role.toml` è un client aziendale.
pub fn load() -> Option<RoleInfo> {
    if let Some(r) = std::fs::read_to_string(path()).ok().and_then(|s| toml::from_str::<RoleInfo>(&s).ok()) {
        return Some(r);
    }
    if crate::config::path().exists() {
        return Some(RoleInfo { role: Role::Client, mode: Some(Mode::Enterprise), set_unix: 0 });
    }
    None
}

fn write(info: &RoleInfo) -> Result<()> {
    let d = crate::config::dir();
    std::fs::create_dir_all(&d)?;
    crate::config::write_atomic(&path(), toml::to_string(info)?.as_bytes())
}

/// Imposta il ruolo dall'interfaccia (processo privilegiato). Il client aziendale si ottiene solo
/// con [`set_enterprise`] dopo l'installazione di una configurazione firmata.
pub fn set_from_ui(role: Role, mode: Option<Mode>) -> Result<RoleInfo> {
    if role == Role::Client && mode.is_none() {
        bail!(m!("err.role_mode"));
    }
    if mode == Some(Mode::Enterprise) {
        bail!(m!("err.role_needs_config"));
    }
    if let Some(cur) = load() {
        if cur.role == role && cur.mode == mode {
            return Ok(cur);
        }
        if cur.is_enterprise() {
            bail!(m!("err.role_locked"));
        }
        bail!(m!("err.role_already_set"));
    }
    let info = RoleInfo { role, mode: if role == Role::Client { mode } else { None }, set_unix: crate::util::now_unix() };
    write(&info)?;
    Ok(info)
}

/// Passaggio a client aziendale (dopo l'installazione della configurazione firmata).
pub fn set_enterprise() -> Result<RoleInfo> {
    if let Some(cur) = load() {
        if cur.role == Role::Server {
            bail!(m!("err.role_is_server"));
        }
    }
    let info = RoleInfo { role: Role::Client, mode: Some(Mode::Enterprise), set_unix: crate::util::now_unix() };
    write(&info)?;
    Ok(info)
}

/// Ruolo server (configurazione iniziale del server completata).
pub fn set_server() -> Result<RoleInfo> {
    if let Some(cur) = load() {
        if cur.role != Role::Server {
            bail!(m!("err.role_already_set"));
        }
    }
    let info = RoleInfo { role: Role::Server, mode: None, set_unix: crate::util::now_unix() };
    write(&info)?;
    Ok(info)
}

/// Solo riga di comando, come amministratore: dimentica il ruolo (la configurazione resta).
pub fn reset() -> Result<()> {
    match std::fs::remove_file(path()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

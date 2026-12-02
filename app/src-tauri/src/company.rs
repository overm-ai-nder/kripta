//! Operazioni della postazione aziendale verso il server, eseguite SOLO dal processo
//! privilegiato (fase 4): la chiave privata della postazione sta nell'archivio protetto e
//! l'interfaccia non la vede.
//!
//! * deposito delle chiavi di ripristino (con coda in `<cartella di sistema>/pending`);
//! * sincronizzazione periodica: registrazione, coda, criteri firmati, stato per l'interfaccia;
//! * segnalazioni (minacce, stato dei criteri);
//! * **sblocco automatico online con cache**: il server apre il blocco sigillato dell'unità e
//!   restituisce password/keyfile; la risposta resta in cache (archivio protetto) per i giorni
//!   decisi dall'amministratore, così l'unità si apre anche senza rete. Una postazione revocata
//!   perde subito la cache al primo contatto con il server.

use crate::config::Config;
use crate::escrow_client::{self, QueryError};
use crate::protocol::KeyEscrowResult;
use anyhow::{bail, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use kripta_core::orgblock::OrgBlock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use zeroize::Zeroizing;

const CACHE_SECRET: &str = "unlock-cache";

pub fn pending_dir() -> PathBuf {
    crate::config::dir().join("pending")
}
fn status_path() -> PathBuf {
    crate::config::dir().join("server-status.json")
}

fn block_on<T: Send + 'static>(f: impl std::future::Future<Output = Result<T>> + Send + 'static) -> Result<T> {
    kripta_escrow::block_on(f)
}

// ------------------------------------------------------------------ cache dello sblocco

#[derive(Serialize, Deserialize, Clone, Default)]
struct CacheEntry {
    company: bool,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    keyfile: Option<String>,
    expires_unix: u64,
}

type Cache = HashMap<String, CacheEntry>;

fn cache_load() -> Cache {
    crate::secstore::get(CACHE_SECRET).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}
fn cache_save(c: &Cache) {
    let now = crate::util::now_unix();
    let live: Cache = c.iter().filter(|(_, e)| e.expires_unix > now).map(|(k, v)| (k.clone(), v.clone())).collect();
    if let Ok(j) = serde_json::to_vec(&live) {
        let j = Zeroizing::new(j);
        let _ = crate::secstore::put(CACHE_SECRET, &j);
    }
}
fn cache_put(vid: &uuid::Uuid, e: CacheEntry) {
    let mut c = cache_load();
    if e.expires_unix > crate::util::now_unix() {
        c.insert(vid.to_string(), e);
    } else {
        c.remove(&vid.to_string());
    }
    cache_save(&c);
}
fn cache_get(vid: &uuid::Uuid) -> Option<CacheEntry> {
    cache_load().get(&vid.to_string()).filter(|e| e.expires_unix > crate::util::now_unix()).cloned()
}
/// Postazione revocata: via tutte le password in cache.
pub fn cache_clear() {
    crate::secstore::delete(CACHE_SECRET);
}

fn expiry(days: u32) -> u64 {
    if days == 0 {
        0
    } else {
        crate::util::now_unix() + days as u64 * 86_400
    }
}

/// Unità appena cifrata da questa postazione: aziendale (e, con lo sblocco automatico, apribile)
/// anche prima che il deposito arrivi al server.
pub fn remember(vid: &uuid::Uuid, password: Option<&str>, keyfile: Option<&[u8]>, days: u32) {
    // Senza cache (0 giorni) resta comunque valida 1 giorno per l'unità appena creata, così
    // l'utente può usarla subito anche se il deposito è ancora in coda.
    let e = CacheEntry {
        company: true,
        password: password.map(str::to_string),
        keyfile: keyfile.map(|k| B64.encode(k)),
        expires_unix: expiry(days.max(1)),
    };
    cache_put(vid, e);
}

/// Esito del riconoscimento di un'unità.
pub struct Resolution {
    pub company: bool,
    pub password: Option<Zeroizing<String>>,
    pub keyfile: Option<Zeroizing<Vec<u8>>>,
    /// "online" o "cache".
    pub source: &'static str,
}

fn decode_kf(k: Option<&str>) -> Option<Zeroizing<Vec<u8>>> {
    k.and_then(|k| B64.decode(k).ok()).map(Zeroizing::new)
}

/// Chiede al server se l'unità è dell'organizzazione e, se il blocco la contiene, la sua password.
/// Senza rete usa la cache non scaduta.
pub fn resolve(cfg: &Config, vid: uuid::Uuid, org: Option<&OrgBlock>) -> Result<Resolution> {
    if !cfg.is_v2() {
        // Server 1.x: nessuna API di sblocco; vale solo l'appartenenza dichiarata dal blocco.
        let pk = kripta_core::escrow::parse_public_key(&cfg.server_public_key)?;
        return Ok(Resolution { company: org.is_some_and(|o| o.belongs_to(&pk)), password: None, keyfile: None, source: "online" });
    }
    let sealed = org.map(|o| o.sealed_b64()).unwrap_or_default();
    let c = cfg.clone();
    let r = kripta_escrow::block_on(async move { Ok(escrow_client::unlock_query(&c, vid, &sealed).await) })?;
    match r {
        Ok(a) => {
            let e = CacheEntry { company: a.company, password: a.password.clone(), keyfile: a.keyfile.clone(), expires_unix: if a.company { expiry(a.cache_days) } else { 0 } };
            cache_put(&vid, e);
            Ok(Resolution {
                company: a.company,
                password: a.password.map(Zeroizing::new),
                keyfile: decode_kf(a.keyfile.as_deref()),
                source: "online",
            })
        }
        Err(QueryError::Rejected { revoked, error }) => {
            if revoked {
                cache_clear();
            }
            Err(error)
        }
        Err(QueryError::Network(error)) => match cache_get(&vid) {
            Some(e) => Ok(Resolution {
                company: e.company,
                password: e.password.clone().map(Zeroizing::new),
                keyfile: decode_kf(e.keyfile.as_deref()),
                source: "cache",
            }),
            None => bail!(m!("err.unlock_offline", crate::i18n::marker_text(&format!("{error:#}")))),
        },
    }
}

// ------------------------------------------------------------------ deposito delle chiavi

/// Accoda e invia la chiave sigillata. Restituisce (depositata, errore).
pub fn deposit(cfg: &Config, r: &KeyEscrowResult) -> (bool, String) {
    let sub = escrow_client::build_submission(r);
    let queued = escrow_client::enqueue(&pending_dir(), &sub);
    let c = cfg.clone();
    let sub2 = sub.clone();
    match block_on(async move { escrow_client::submit(&c, &sub2).await }) {
        Ok(()) => {
            if let Ok(p) = queued {
                let _ = std::fs::remove_file(p);
            }
            write_status(None);
            (true, String::new())
        }
        Err(e) => {
            write_status(None);
            (false, format!("{e:#}"))
        }
    }
}

/// Deposito rimasto nella coda dell'utente (fino alla fase 3 l'interfaccia parlava col server):
/// contiene solo dati sigillati, il servizio lo mette nella propria coda.
pub fn queue_deposit(json: &str) -> Result<()> {
    if !crate::role::load().is_some_and(|r| r.is_enterprise()) {
        bail!(m!("err.policy_not_enterprise"));
    }
    let sub: kripta_core::escrow::EscrowSubmission = serde_json::from_str(json)?;
    escrow_client::enqueue(&pending_dir(), &sub)?;
    write_status(None);
    Ok(())
}

/// Registra la postazione (prima di modificare un disco).
pub fn ensure_enrolled(cfg: &Config) -> Result<String> {
    let c = cfg.clone();
    block_on(async move { escrow_client::ensure_enrolled(&c).await })
}

// ------------------------------------------------------------------ sincronizzazione

/// Stato per l'interfaccia (file leggibile da tutti, scritto dal servizio).
#[derive(Serialize, Deserialize, Default, Clone)]
pub struct ServerStatus {
    pub device: String,
    pub pending: usize,
    pub last_sync_unix: u64,
    pub error: String,
    pub policy_issued: u64,
    pub secret_store: String,
}

pub fn read_status() -> ServerStatus {
    std::fs::read(status_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn write_status(update: Option<(&str, &str)>) {
    let mut s = read_status();
    if let Some((device, error)) = update {
        s.device = device.to_string();
        s.error = error.to_string();
        s.last_sync_unix = crate::util::now_unix();
    }
    s.pending = escrow_client::pending_count(&pending_dir());
    s.policy_issued = crate::config::effective_policy().issued_unix;
    s.secret_store = crate::secstore::backend().to_string();
    if let Ok(j) = serde_json::to_vec_pretty(&s) {
        let _ = crate::config::write_atomic(&status_path(), &j);
    }
}

/// Registrazione, invio della coda, criteri firmati. Eseguita dal servizio ogni 10 minuti e su
/// richiesta dell'interfaccia.
pub fn sync() -> Result<serde_json::Value> {
    if !crate::role::load().is_some_and(|r| r.is_enterprise()) {
        bail!(m!("err.policy_not_enterprise"));
    }
    let cfg = Config::load()?;
    let c = cfg.clone();
    let res = block_on(async move {
        let device = escrow_client::ensure_enrolled(&c).await?;
        let (sent, left) = escrow_client::flush(&c, &pending_dir()).await;
        let policy = if c.is_v2() { escrow_client::fetch_policy(&c).await.ok() } else { None };
        Ok((device, sent, left, policy))
    });
    match res {
        Ok((device, sent, left, policy)) => {
            let mut changed = false;
            if let Some((signed, issued)) = policy {
                let cur = crate::config::effective_policy();
                if cur.source != "enterprise" || issued > cur.issued_unix {
                    let e = crate::config::install_signed_policy(&signed)?;
                    let items = crate::protect::apply(&e.policy);
                    changed = true;
                    let _ = report("policy-status", &format!("criteri del {issued} applicati: {}", serde_json::to_string(&items).unwrap_or_default()));
                }
            }
            write_status(Some((&device, "")));
            Ok(serde_json::json!({ "device": device, "sent": sent, "left": left, "policy_changed": changed }))
        }
        Err(e) => {
            let msg = format!("{e:#}");
            let device = if msg.contains("err.srv_device_revoked") {
                cache_clear();
                "revoked"
            } else {
                ""
            };
            write_status(Some((device, &msg)));
            Err(e)
        }
    }
}

/// Segnalazione all'amministrazione.
pub fn report(kind: &str, detail: &str) -> Result<()> {
    if !crate::role::load().is_some_and(|r| r.is_enterprise()) {
        return Ok(());
    }
    let cfg = Config::load()?;
    let (k, d) = (kind.to_string(), detail.to_string());
    block_on(async move { escrow_client::report(&cfg, &k, &d).await })
}

#[cfg(test)]
mod tests {
    use super::*;

    // KRIPTA_CONFIG vale solo nelle build di sviluppo.
    #[cfg(debug_assertions)]
    #[test]
    fn cache_expiry_and_clear() {
        let _l = crate::config::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("kripta-cache-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&root).unwrap();
        std::env::set_var("KRIPTA_CONFIG", root.join("kripta.toml"));
        let (a, b) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        remember(&a, Some("Password-Casuale-1"), Some(b"kf"), 7);
        let e = cache_get(&a).unwrap();
        assert!(e.company && e.password.as_deref() == Some("Password-Casuale-1"));
        assert_eq!(decode_kf(e.keyfile.as_deref()).unwrap().as_slice(), b"kf");
        // Voce scaduta: ignorata e rimossa al salvataggio successivo.
        cache_put(&b, CacheEntry { company: true, password: None, keyfile: None, expires_unix: 1 });
        assert!(cache_get(&b).is_none());
        assert!(!cache_load().contains_key(&b.to_string()));
        cache_clear();
        assert!(cache_get(&a).is_none());
        std::env::remove_var("KRIPTA_CONFIG");
        let _ = std::fs::remove_dir_all(&root);
    }
}

//! Protocollo tra interfaccia (utente) e processo privilegiato.
//! Una richiesta JSON per riga; il processo privilegiato risponde con una
//! sequenza di eventi JSON (uno per riga) terminata da `done` o `error`.
//! Durante l'esecuzione l'interfaccia può inviare una riga `skip` (interrompe la cancellazione
//! sicura e prosegue) o `abort` (annulla l'operazione).

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Encrypt {
        target: String,
        password: String,
        /// Cancellazione sicura completa scelta dall'utente (None = impostazione della configurazione).
        #[zeroize(skip)]
        #[serde(default)]
        full_wipe: Option<bool>,
        /// Aggiunge il kit di apertura (partizione in chiaro con Kripta portabile): ripartiziona il disco.
        #[zeroize(skip)]
        #[serde(default)]
        kit: bool,
        /// Nome dell'unità (etichetta del file system cifrato); vuoto = «KRIPTA».
        #[zeroize(skip)]
        #[serde(default)]
        label: String,
    },
    Probe { target: String },
    Unlock {
        target: String,
        password: String,
        uid: u32,
        gid: u32,
        /// Keyfile scelto dall'utente (base64), se non è custodito da questa postazione.
        #[serde(default)]
        keyfile: Option<String>,
    },
    /// Sblocco con una chiavetta di sicurezza FIDO2 registrata (PIN vuoto = impronta).
    FidoUnlock {
        target: String,
        #[serde(default)]
        pin: Option<String>,
        uid: u32,
        gid: u32,
    },
    /// Registra la chiavetta collegata sull'unità (serve la password attuale).
    FidoEnroll {
        target: String,
        password: String,
        #[serde(default)]
        keyfile: Option<String>,
        #[serde(default)]
        pin: Option<String>,
        label: String,
    },
    /// Rimuove una chiavetta registrata.
    FidoRemove { target: String, id: String },
    /// Chiavette collegate e loro caratteristiche.
    FidoDevices,
    /// Postazione aziendale: sblocco senza password (password chiesta al server, o in cache).
    AutoUnlock { target: String, uid: u32, gid: u32 },
    /// Uso personale: copia del keyfile di un volume Massimo, da salvare dove l'utente sceglie.
    ExportKeyfile { volume_id: String },
    /// Postazione aziendale: registrazione, coda delle chiavi, criteri (eseguita dal servizio).
    ServerSync,
    /// Deposito rimasto nella coda dell'utente (versioni precedenti): passa alla coda del servizio.
    QueueDeposit { submission: String },
    /// Segnalazione all'amministrazione (minacce, avvisi).
    Report { kind: String, detail: String },
    Lock { target: String, mount_point: String },
    Recover { target: String, recovery_key: String, new_password: String },
    ChangePassword {
        target: String,
        old_password: String,
        new_password: String,
        #[serde(default)]
        keyfile: Option<String>,
    },
    Partition { disk: String, expected_size: u64, scheme: String, parts: Vec<crate::partition::PartSpec> },
    /// Installa un pacchetto di configurazione firmato (`.kripta-config`).
    InstallConfig { data: String },
    /// Installa i componenti mancanti / aggiorna VeraCrypt. `installer` vuoto = installer
    /// incluso nel pacchetto; altrimenti file scaricato con la lista SHA-256 firmata.
    InstallVeraCrypt { installer: String, sums: String, sums_sig: String },
    /// Primo avvio: ruolo Server o Client personale (il client aziendale si ottiene con InstallConfig).
    SetRole { role: String, mode: String },
    /// Criteri firmati ricevuti dal server (postazione aziendale).
    ApplyPolicy { signed: String },
    /// Criteri scelti dall'utente (uso personale).
    SetPersonalPolicy {
        #[zeroize(skip)]
        policy: kripta_core::policy::Policy,
    },
    /// Riapplica i criteri in vigore (dopo un aggiornamento o se modificati a mano).
    ReapplyPolicy,
    /// Scarica, verifica e avvia l'installazione dell'ultima versione di Kripta.
    UpdateInstall,
    /// Situazione prima della disinstallazione (dati del server, keyfile non esportati, depositi in coda).
    UninstallCheck,
    /// Disinstallazione completa in un processo separato (l'interfaccia poi si chiude).
    Uninstall { delete_server_data: bool },
    /// Primo avvio nel ruolo Server: chiavi, certificato, amministratore e servizio di sistema.
    SetupServer {
        hosts: Vec<String>,
        port: u16,
        organization: String,
        admin_user: String,
        admin_password: String,
        /// None = SQLite integrato; altrimenti database del cliente (password compresa).
        #[zeroize(skip)]
        #[serde(default)]
        storage: Option<kripta_escrow::db::StorageConfig>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    Progress { phase: String, pct: f64, detail: String },
    Done { result: serde_json::Value },
    Error { message: String },
}

/// Risultato di un'operazione che genera una nuova chiave di ripristino.
/// Contiene solo la chiave SIGILLATA per il server: l'interfaccia non la vede mai.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyEscrowResult {
    pub volume_id: uuid::Uuid,
    pub created_unix: u64,
    pub sealed: String,
    pub device_label: String,
    pub device_model: String,
    pub device_serial: String,
    pub device_size: u64,
    /// Solo modalità personale: chiave di ripristino in chiaro da mostrare all'utente
    /// (nessun server: la custodisce l'utente).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub personal_key: Option<String>,
    /// Aziendale: deposito presso il server riuscito (eseguito dal processo privilegiato).
    #[serde(default)]
    pub escrowed: bool,
    #[serde(default)]
    pub escrow_error: String,
    #[serde(default)]
    pub profile: kripta_core::profile::Profile,
    /// Password casuale + sblocco automatico sui PC aziendali.
    #[serde(default)]
    pub auto_unlock: bool,
    /// Il volume richiede un keyfile (profilo Massimo).
    #[serde(default)]
    pub keyfile: bool,
    /// Chiavette di sicurezza rimosse perché custodivano la vecchia password (recupero).
    #[serde(default)]
    pub fido_cleared: usize,
    /// Kit di apertura scritto sulla partizione in chiaro.
    #[serde(default)]
    pub kit: bool,
    /// Kit richiesto ma non scritto (la cifratura è comunque riuscita).
    #[serde(default)]
    pub kit_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockResult {
    pub volume_id: uuid::Uuid,
    pub mount_point: String,
    /// Montata in sola lettura (criterio «scrittura solo sulle unità aziendali»).
    #[serde(default)]
    pub readonly: bool,
    /// Sblocco automatico: "online" (server) o "cache".
    #[serde(default)]
    pub auto: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub kripta: bool,
    pub volume_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub profile: kripta_core::profile::Profile,
    /// Serve un keyfile (profilo Massimo) e se questa postazione lo custodisce.
    #[serde(default)]
    pub keyfile: bool,
    #[serde(default)]
    pub keyfile_local: bool,
    /// Unità della propria organizzazione (blocco sigillato con la chiave del server).
    #[serde(default)]
    pub company: bool,
    /// Si apre senza password sui PC aziendali.
    #[serde(default)]
    pub auto_unlock: bool,
    /// Chiavette di sicurezza registrate.
    #[serde(default)]
    pub fido_keys: Vec<FidoKeySummary>,
    /// Chiavette consentite su questa postazione (criterio aziendale).
    #[serde(default)]
    pub fido_allowed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FidoKeySummary {
    pub id: String,
    pub label: String,
    pub created_unix: u64,
}

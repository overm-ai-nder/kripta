//! Configurazione aziendale, distribuita dall'IT in una posizione di sistema
//! scrivibile solo dagli amministratori:
//!
//! * Windows: `%ProgramData%\Kripta\kripta.toml`
//! * macOS:   `/Library/Application Support/Kripta/kripta.toml`
//! * Linux:   `/etc/kripta/kripta.toml`
//!
//! La chiave pubblica del server viene letta da qui anche dal processo
//! privilegiato: l'utente non può sostituirla con una propria e quindi non può
//! mai decifrare la chiave di ripristino.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    /// 1 = configurazione 1.x (`server_url` + CA), 2 = server Kripta con impronta del certificato.
    #[serde(default)]
    pub format_version: u32,
    #[serde(default)]
    pub organization: String,
    /// Indirizzo del server Kripta (nome DNS o IP) e porta TCP (formato 2).
    #[serde(default)]
    pub server_host: String,
    #[serde(default = "default_port")]
    pub server_port: u16,
    /// Impronta SHA-256 del certificato TLS del server: le connessioni con un certificato diverso
    /// vengono rifiutate (nessuna CA necessaria, nessuna intercettazione possibile).
    #[serde(default)]
    pub server_cert_sha256: String,
    /// URL base del server (formato 1.x, https://...).
    #[serde(default)]
    pub server_url: String,
    /// Token di registrazione: consente SOLO il deposito di chiavi.
    pub enrollment_token: String,
    /// Chiave pubblica X25519 del server (base64).
    pub server_public_key: String,
    /// Riempimento casuale dell'intera unità prima della cifratura (consigliato).
    #[serde(default = "yes")]
    pub full_wipe: bool,
    /// Percorso alternativo dell'eseguibile VeraCrypt.
    #[serde(default)]
    pub veracrypt_path: String,
    /// Solo per test: consente http:// non cifrato.
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Certificato CA aggiuntivo (PEM) per il server interno.
    #[serde(default)]
    pub ca_certificate: String,
    /// Verifica all'avvio se è disponibile una versione più recente di VeraCrypt.
    #[serde(default = "yes")]
    pub veracrypt_update_check: bool,
    /// URL alternativo (mirror interno) dell'API "ultima release" di VeraCrypt, con lo
    /// stesso formato dell'API GitHub. Vuoto = GitHub ufficiale.
    #[serde(default)]
    pub veracrypt_release_api: String,
    /// Criteri di protezione USB iniziali (aggiornati poi dal server con pacchetti firmati).
    #[serde(default)]
    pub policy: Option<kripta_core::policy::Policy>,
}

fn yes() -> bool {
    true
}
fn default_port() -> u16 {
    443
}

pub fn system_path() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
        PathBuf::from(base).join("Kripta").join("kripta.toml")
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/Kripta/kripta.toml")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/etc/kripta/kripta.toml")
    }
}

/// Percorso effettivo. `KRIPTA_CONFIG` è ammesso solo nelle build di sviluppo.
pub fn path() -> PathBuf {
    if cfg!(debug_assertions) {
        if let Ok(p) = std::env::var("KRIPTA_CONFIG") {
            return PathBuf::from(p);
        }
    }
    system_path()
}

impl Config {
    pub fn load() -> Result<Self> {
        let p = path();
        // Il file completo (con il token) è leggibile solo dal servizio privilegiato: l'interfaccia,
        // eseguita come utente, legge la copia pubblica senza token.
        let s = match std::fs::read_to_string(&p) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => std::fs::read_to_string(public_path())
                .with_context(|| m!("err.config_missing", p.display()))?,
            Err(e) => return Err(e).with_context(|| m!("err.config_missing", p.display())),
        };
        let c: Config = toml::from_str(&s).context(m!("err.config_invalid"))?;
        c.validate()?;
        Ok(c)
    }

    fn validate(&self) -> Result<()> {
        kripta_core::escrow::parse_public_key(&self.server_public_key).context(m!("err.config_pubkey"))?;
        if self.enrollment_token.trim().is_empty() {
            bail!(m!("err.config_token"));
        }
        if self.is_v2() {
            if self.server_host.contains(['/', ' ', '@']) || self.server_port == 0 {
                bail!(m!("err.config_host"));
            }
            if self.pin().is_none() {
                bail!(m!("err.config_pin"));
            }
            return Ok(());
        }
        if !self.server_url.starts_with("https://") && !(self.allow_insecure_http && self.server_url.starts_with("http://")) {
            bail!(m!("err.config_https"));
        }
        Ok(())
    }

    /// Configurazione formato 2: server Kripta con TLS integrato, impronta e registrazione della postazione.
    pub fn is_v2(&self) -> bool {
        !self.server_host.trim().is_empty()
    }

    pub fn pin(&self) -> Option<String> {
        kripta_core::identity::normalize_fingerprint(&self.server_cert_sha256)
    }

    /// URL base del server; `port` sostituisce quella della configurazione (migrazione della porta).
    pub fn base_url(&self, port: Option<u16>) -> String {
        if self.is_v2() {
            let host = self.server_host.trim();
            let host = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_string() };
            format!("https://{host}:{}", port.unwrap_or(self.server_port))
        } else {
            self.server_url.trim_end_matches('/').to_string()
        }
    }

    /// Descrizione del server per le Impostazioni.
    pub fn server_label(&self) -> String {
        if self.is_v2() {
            format!("{}:{}", self.server_host.trim(), self.server_port)
        } else {
            self.server_url.clone()
        }
    }
}

// ------------------------------------------------------------------ criteri di protezione USB

use kripta_core::policy::{Policy, SignedPolicy};

fn policy_path() -> PathBuf {
    dir().join("policy.json")
}
fn personal_policy_path() -> PathBuf {
    dir().join("personal-policy.json")
}

#[derive(Debug, Clone, Serialize)]
pub struct EffectivePolicy {
    pub policy: Policy,
    /// "enterprise" (firmati dal server), "config" (dal file di configurazione), "personal", "default", "none".
    pub source: String,
    pub issued_unix: u64,
    /// L'utente non può modificarli (postazione aziendale).
    pub locked: bool,
}

fn stored_signed() -> Option<SignedPolicy> {
    let s: SignedPolicy = serde_json::from_slice(&std::fs::read(policy_path()).ok()?).ok()?;
    s.verify().ok()?;
    trusted_signer(&s.signer).then_some(s)
}

/// La chiave di firma dei criteri è quella già fidata per la configurazione.
fn trusted_signer(signer: &str) -> bool {
    let embedded = embedded_keys();
    if !embedded.is_empty() {
        return embedded.iter().any(|k| k == signer.trim());
    }
    std::fs::read_to_string(pinned_key_path()).map(|k| k.trim() == signer.trim()).unwrap_or(false)
}

/// Criteri in vigore su questa postazione.
pub fn effective_policy() -> EffectivePolicy {
    match crate::role::load() {
        Some(r) if r.is_enterprise() => {
            if let Some(s) = stored_signed() {
                return EffectivePolicy { policy: s.policy, source: "enterprise".into(), issued_unix: s.issued_unix, locked: true };
            }
            let p = Config::load().ok().and_then(|c| c.policy);
            EffectivePolicy { source: if p.is_some() { "config" } else { "default" }.into(), policy: p.unwrap_or_default(), issued_unix: 0, locked: true }
        }
        Some(r) if r.is_personal() => {
            let p: Option<Policy> = std::fs::read(personal_policy_path()).ok().and_then(|b| serde_json::from_slice(&b).ok());
            EffectivePolicy { source: if p.is_some() { "personal" } else { "default" }.into(), policy: p.unwrap_or_default(), issued_unix: 0, locked: false }
        }
        _ => EffectivePolicy { policy: Policy::default(), source: "none".into(), issued_unix: 0, locked: false },
    }
}

/// Installa criteri firmati ricevuti dal server (processo privilegiato: verifica tutto da sé).
pub fn install_signed_policy(json: &str) -> Result<EffectivePolicy> {
    if !crate::role::load().is_some_and(|r| r.is_enterprise()) {
        bail!(crate::m!("err.policy_not_enterprise"));
    }
    let s: SignedPolicy = serde_json::from_str(json).map_err(|_| anyhow::anyhow!(crate::m!("err.policy_format")))?;
    s.verify().map_err(|e| anyhow::anyhow!(e.to_string()))?;
    if !trusted_signer(&s.signer) {
        bail!(crate::m!("err.policy_untrusted"));
    }
    if let Some(cur) = stored_signed() {
        if s.issued_unix < cur.issued_unix {
            bail!(crate::m!("err.policy_older"));
        }
    }
    write_atomic(&policy_path(), json.as_bytes())?;
    Ok(effective_policy())
}

/// Criteri scelti dall'utente (solo uso personale).
pub fn set_personal_policy(p: &Policy) -> Result<EffectivePolicy> {
    if !crate::role::load().is_some_and(|r| r.is_personal()) {
        bail!(crate::m!("err.role_locked"));
    }
    std::fs::create_dir_all(dir())?;
    write_atomic(&personal_policy_path(), &serde_json::to_vec_pretty(p)?)?;
    Ok(effective_policy())
}

// ------------------------------------------------------------------ identità della postazione

/// Identità TLS della postazione (formato 2), generata all'importazione della configurazione.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub device_id: uuid::Uuid,
    pub created_unix: u64,
    pub fingerprint: String,
    #[serde(skip)]
    pub cert_pem: String,
    #[serde(skip)]
    pub key_pem: String,
}

fn device_json() -> PathBuf {
    dir().join("device.json")
}
fn device_cert() -> PathBuf {
    dir().join("device-cert.pem")
}
fn device_key() -> PathBuf {
    dir().join("device-key.pem")
}

/// Nome della chiave privata della postazione nell'archivio protetto (`secstore`).
const DEVICE_KEY_SECRET: &str = "device-key";

/// Identità completa della postazione (con la chiave privata): disponibile solo al processo
/// privilegiato, che è l'unico a parlare con il server.
pub fn device_identity() -> Option<DeviceIdentity> {
    let mut d = device_public()?;
    migrate_device_key();
    let key = crate::secstore::get(DEVICE_KEY_SECRET)?;
    d.key_pem = String::from_utf8(key.to_vec()).ok()?;
    Some(d)
}

/// Identità pubblica (ID e impronta del certificato), leggibile anche dall'interfaccia.
pub fn device_public() -> Option<DeviceIdentity> {
    let mut d: DeviceIdentity = serde_json::from_slice(&std::fs::read(device_json()).ok()?).ok()?;
    d.cert_pem = std::fs::read_to_string(device_cert()).ok()?;
    Some(d)
}

/// Fino alla fase 3 la chiave era in `device-key.pem`, leggibile dagli utenti locali: al primo uso
/// da parte del processo privilegiato viene spostata nell'archivio protetto e il file cancellato.
fn migrate_device_key() {
    let old = device_key();
    if !old.exists() || !crate::util::is_elevated() && !cfg!(test) {
        return;
    }
    if let Ok(pem) = std::fs::read(&old) {
        if crate::secstore::put(DEVICE_KEY_SECRET, &pem).is_ok() {
            let _ = crate::util::secure_delete(&old);
        }
    }
}

/// Crea l'identità della postazione se non esiste (processo privilegiato). Resta la stessa anche
/// se la configurazione viene aggiornata: il server riconosce sempre lo stesso PC.
fn ensure_device_identity() -> Result<DeviceIdentity> {
    if let Some(d) = device_identity() {
        return Ok(d);
    }
    let id = uuid::Uuid::new_v4();
    let ident = kripta_core::identity::generate_device(&id).map_err(|e| anyhow::anyhow!("{e}"))?;
    let d = DeviceIdentity {
        device_id: id,
        created_unix: crate::util::now_unix(),
        fingerprint: ident.fingerprint,
        cert_pem: ident.cert_pem,
        key_pem: ident.key_pem,
    };
    // La chiave privata va nell'archivio protetto (file solo root, DPAPI, systemd-creds): solo il
    // servizio privilegiato la legge. Prima la chiave, poi certificato e descrizione: se il
    // salvataggio fallisce non resta un certificato che non corrisponde a `device.json`.
    crate::secstore::put(DEVICE_KEY_SECRET, d.key_pem.as_bytes())?;
    write_atomic(&device_cert(), d.cert_pem.as_bytes())?;
    write_atomic(&device_json(), &serde_json::to_vec_pretty(&d)?)?;
    Ok(d)
}

// ------------------------------------------------------------------ configurazione firmata

/// Chiavi di firma incorporate nella build (`KRIPTA_PROVISIONING_KEYS=chiave1,chiave2`).
/// Se presenti, sono le uniche accettate.
pub fn embedded_keys() -> Vec<String> {
    option_env!("KRIPTA_PROVISIONING_KEYS")
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Cartella di sistema di Kripta (scrivibile solo dagli amministratori).
pub fn dir() -> PathBuf {
    path().parent().map(|p| p.to_path_buf()).unwrap_or_default()
}
/// Chiave del firmatario della configurazione installata (fiducia al primo uso).
fn pinned_key_path() -> PathBuf {
    dir().join("provisioning.pub")
}
/// Copia del pacchetto firmato installato (contiene il token: solo processo privilegiato).
fn package_copy_path() -> PathBuf {
    dir().join("kripta-config.json")
}
/// Copia della configurazione senza token, leggibile dall'interfaccia.
pub fn public_path() -> PathBuf {
    path().with_file_name("kripta.public.toml")
}
/// Dati pubblici del pacchetto firmato installato (per le Impostazioni).
fn package_info_path() -> PathBuf {
    dir().join("kripta-config.info.json")
}
/// Valore che sostituisce il token nella copia pubblica.
const TOKEN_REDACTED: &str = "-";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PublicPackage {
    organization: String,
    issued_unix: u64,
    fingerprint: String,
}

/// Rende privati i file che contengono il token di registrazione e rigenera le copie pubbliche
/// per l'interfaccia. Eseguito dal processo privilegiato all'avvio del servizio e dopo
/// l'importazione: copre anche i file copiati a mano dall'IT nella cartella di sistema.
pub fn protect_installed() -> Result<()> {
    let p = path();
    let Ok(text) = std::fs::read_to_string(&p) else { return Ok(()) };
    restrict_file(&p);
    if package_copy_path().exists() {
        restrict_file(&package_copy_path());
    }
    let mut c: Config = toml::from_str(&text).context(m!("err.config_invalid"))?;
    c.enrollment_token = TOKEN_REDACTED.into();
    write_if_changed(&public_path(), toml::to_string(&c)?.as_bytes())?;
    match installed_package() {
        Some(pkg) => {
            let info = PublicPackage { organization: pkg.organization.clone(), issued_unix: pkg.issued_unix, fingerprint: pkg.fingerprint() };
            write_if_changed(&package_info_path(), &serde_json::to_vec_pretty(&info)?)?;
        }
        None => {
            let _ = std::fs::remove_file(package_info_path());
        }
    }
    Ok(())
}

fn write_if_changed(p: &std::path::Path, data: &[u8]) -> Result<()> {
    if std::fs::read(p).ok().as_deref() == Some(data) {
        return Ok(());
    }
    write_atomic(p, data)
}

/// Permessi del solo proprietario (root / SYSTEM e Administrators) su un file esistente.
fn restrict_file(p: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    crate::secstore::restrict_file(p);
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageInfo {
    pub organization: String,
    pub server_port: u16,
    pub server_cert_sha256: String,
    pub issued_unix: u64,
    pub fingerprint: String,
    pub server_url: String,
    /// "embedded" (chiave incorporata nella build), "pinned" (stessa chiave della
    /// configurazione installata), "new" (prima importazione: confermare l'impronta).
    pub trust: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstalledInfo {
    pub installed: bool,
    pub device_id: String,
    pub server_cert_sha256: String,
    pub signed: bool,
    pub organization: String,
    pub issued_unix: u64,
    pub fingerprint: String,
    pub server_url: String,
    pub path: String,
}

/// Livello di fiducia nel firmatario, oppure errore se la chiave non è accettabile.
fn trust_for(signer: &str) -> Result<&'static str> {
    let embedded = embedded_keys();
    if !embedded.is_empty() {
        if embedded.iter().any(|k| k == signer.trim()) {
            return Ok("embedded");
        }
        bail!(crate::m!("err.cfg_untrusted"));
    }
    if let Ok(pinned) = std::fs::read_to_string(pinned_key_path()) {
        if pinned.trim() == signer.trim() {
            return Ok("pinned");
        }
        bail!(crate::m!("err.cfg_other_signer", kripta_core::provision::fingerprint(pinned.trim())));
    }
    if path().exists() {
        // Configurazione distribuita manualmente dall'IT: non può essere sostituita
        // da un pacchetto firmato con una chiave sconosciuta.
        bail!(crate::m!("err.cfg_managed"));
    }
    Ok("new")
}

fn parse_package(data: &[u8]) -> Result<(kripta_core::provision::SignedConfig, Config)> {
    let pkg = kripta_core::provision::SignedConfig::parse_and_verify(data).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let cfg: Config = toml::from_str(&pkg.config).context(crate::m!("err.config_invalid"))?;
    cfg.validate()?;
    Ok((pkg, cfg))
}

/// Verifica un pacchetto senza installarlo (per la conferma nell'interfaccia).
pub fn inspect_package(data: &[u8]) -> Result<PackageInfo> {
    let (pkg, cfg) = parse_package(data)?;
    let trust = trust_for(&pkg.signer)?;
    Ok(PackageInfo {
        organization: pkg.organization.clone(),
        issued_unix: pkg.issued_unix,
        fingerprint: pkg.fingerprint(),
        server_url: cfg.server_label(),
        server_port: cfg.server_port,
        server_cert_sha256: cfg.pin().unwrap_or_default(),
        trust: trust.into(),
    })
}

/// Verifica un pacchetto per il passaggio a un altro server: la firma deve essere valida (e, nelle
/// build con chiavi incorporate, una di quelle), ma può essere diversa da quella in uso.
/// `trust`: "pinned" (stesso firmatario: è un semplice aggiornamento), "embedded" o "other".
pub fn inspect_replacement(data: &[u8]) -> Result<PackageInfo> {
    let (pkg, cfg) = parse_package(data)?;
    let embedded = embedded_keys();
    if !embedded.is_empty() && !embedded.iter().any(|k| k == pkg.signer.trim()) {
        bail!(crate::m!("err.cfg_untrusted"));
    }
    let pinned = std::fs::read_to_string(pinned_key_path()).ok().filter(|p| p.trim() == pkg.signer.trim());
    let trust = if pinned.is_some() {
        "pinned"
    } else if !embedded.is_empty() {
        "embedded"
    } else {
        "other"
    };
    Ok(PackageInfo {
        organization: pkg.organization.clone(),
        issued_unix: pkg.issued_unix,
        fingerprint: pkg.fingerprint(),
        server_url: cfg.server_label(),
        server_port: cfg.server_port,
        server_cert_sha256: cfg.pin().unwrap_or_default(),
        trust: trust.into(),
    })
}

fn norm_fingerprint(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_uppercase()
}

/// File della configurazione aziendale in uso, spostati quando si passa a un altro server.
/// L'identità della postazione resta: il nuovo server registra lo stesso computer.
fn enterprise_files() -> Vec<PathBuf> {
    vec![
        pinned_key_path(),
        package_copy_path(),
        package_info_path(),
        path(),
        public_path(),
        policy_path(),
        dir().join("server-status.json"),
    ]
}

/// Passaggio a un altro server (solo processo amministratore, chiamato da `kripta setup
/// --replace-config`). `expected_fingerprint`: impronta del firmatario confermata dall'utente.
/// La configurazione in uso viene spostata in `previous-config-<istante>` nella cartella di sistema
/// (ripristinata se l'installazione fallisce). Ritorna i dati del pacchetto e la cartella di backup.
pub fn replace_package(data: &[u8], expected_fingerprint: &str) -> Result<(PackageInfo, PathBuf)> {
    let info = inspect_replacement(data)?;
    if norm_fingerprint(expected_fingerprint).is_empty() || norm_fingerprint(expected_fingerprint) != norm_fingerprint(&info.fingerprint) {
        bail!(crate::m!("err.replace_fp_mismatch"));
    }
    if crate::role::load().is_some_and(|r| r.role == crate::role::Role::Server) {
        bail!(crate::m!("err.role_is_server"));
    }
    // Chiavi di ripristino ancora da consegnare al server attuale: andrebbero perse.
    let pending = crate::escrow_client::pending_count(&crate::company::pending_dir());
    if pending > 0 {
        bail!(crate::m!("err.replace_pending", pending));
    }
    let backup = dir().join(format!("previous-config-{}", crate::util::now_unix()));
    std::fs::create_dir_all(&backup)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    crate::secstore::restrict_file(&backup);
    let mut moved = Vec::new();
    for f in enterprise_files() {
        if f.exists() {
            let to = backup.join(f.file_name().unwrap_or_default());
            std::fs::rename(&f, &to).with_context(|| format!("spostamento di {}", f.display()))?;
            moved.push((f, to));
        }
    }
    match install_package(data) {
        Ok(i) => Ok((i, backup)),
        Err(e) => {
            for (f, to) in moved {
                let _ = std::fs::rename(&to, &f);
            }
            let _ = std::fs::remove_dir(&backup);
            Err(e)
        }
    }
}

/// Scrittura atomica di un file pubblico (leggibile da tutti, scrivibile solo dal proprietario).
pub fn write_atomic(path: &std::path::Path, data: &[u8]) -> Result<()> {
    write_with_mode(path, data, false)
}

/// Scrittura atomica di un file con segreti: i permessi ristretti valgono fin dalla creazione,
/// prima che il contenuto venga scritto.
pub fn write_private(path: &std::path::Path, data: &[u8]) -> Result<()> {
    write_with_mode(path, data, true)
}

fn write_with_mode(path: &std::path::Path, data: &[u8], private: bool) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(if private { 0o600 } else { 0o644 });
    }
    let mut f = o.open(&tmp)?;
    #[cfg(unix)]
    {
        // la maschera (umask) può aver tolto permessi: si fissano quelli voluti
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(if private { 0o600 } else { 0o644 }))?;
    }
    #[cfg(windows)]
    if private {
        // ACL ristretta sul file ancora vuoto, poi il contenuto
        crate::secstore::restrict_file(&tmp);
    }
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Installa il pacchetto nella posizione di sistema. Eseguito dal processo
/// privilegiato, che ripete tutte le verifiche (non si fida dell'interfaccia).
pub fn install_package(data: &[u8]) -> Result<PackageInfo> {
    let info = inspect_package(data)?;
    let (pkg, _) = parse_package(data)?;
    if let Some(older) = installed_package() {
        if older.signer == pkg.signer && pkg.issued_unix < older.issued_unix {
            bail!(crate::m!("err.cfg_older"));
        }
    }
    let d = dir();
    std::fs::create_dir_all(&d)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755));
    }
    if crate::role::load().is_some_and(|r| r.role == crate::role::Role::Server) {
        bail!(crate::m!("err.role_is_server"));
    }
    let (_, cfg) = parse_package(data)?;
    write_private(&path(), pkg.config.as_bytes())?;
    write_atomic(&pinned_key_path(), pkg.signer.as_bytes())?;
    write_private(&package_copy_path(), data)?;
    protect_installed()?;
    if cfg.is_v2() {
        ensure_device_identity()?;
    }
    crate::role::set_enterprise()?;
    // Criteri iniziali del file di configurazione applicati subito.
    let _ = crate::protect::apply(&effective_policy().policy);
    Ok(info)
}

fn installed_package() -> Option<kripta_core::provision::SignedConfig> {
    let data = std::fs::read(package_copy_path()).ok()?;
    let pkg = kripta_core::provision::SignedConfig::parse_and_verify(&data).ok()?;
    // Il pacchetto conta solo se corrisponde alla configurazione effettivamente in uso.
    let current = std::fs::read_to_string(path()).ok()?;
    (current == pkg.config).then_some(pkg)
}

/// Stato della configurazione per le Impostazioni.
pub fn installed_info() -> InstalledInfo {
    let cfg = Config::load().ok();
    // Processo privilegiato: pacchetto completo; interfaccia: dati pubblici scritti dal servizio.
    let pkg = installed_package()
        .map(|p| PublicPackage { organization: p.organization.clone(), issued_unix: p.issued_unix, fingerprint: p.fingerprint() })
        .or_else(|| serde_json::from_slice::<PublicPackage>(&std::fs::read(package_info_path()).ok()?).ok());
    InstalledInfo {
        installed: cfg.is_some(),
        device_id: device_public().map(|d| d.device_id.to_string()).unwrap_or_default(),
        server_cert_sha256: cfg.as_ref().and_then(|c| c.pin()).unwrap_or_default(),
        signed: pkg.is_some(),
        organization: pkg.as_ref().map(|p| p.organization.clone()).unwrap_or_default(),
        issued_unix: pkg.as_ref().map(|p| p.issued_unix).unwrap_or(0),
        fingerprint: pkg.as_ref().map(|p| p.fingerprint.clone()).unwrap_or_default(),
        server_url: cfg.map(|c| c.server_label()).unwrap_or_default(),
        path: path().display().to_string(),
    }
}

/// I test che usano `KRIPTA_CONFIG` (variabile di processo) non possono girare in parallelo.
#[cfg(test)]
pub static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use kripta_core::provision::{generate_signing_keypair, sign};

    /// Prima importazione (fiducia al primo uso), aggiornamento, firmatario diverso, versione più vecchia.
    /// Solo in debug: KRIPTA_CONFIG è ignorato nelle build di rilascio.
    #[cfg(debug_assertions)]
    #[test]
    fn signed_config_flow() {
        let _l = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("kripta-cfg-test-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("KRIPTA_CONFIG", dir.join("kripta.toml"));
        let (_, pk) = kripta_core::escrow::generate_keypair();
        let toml = format!("server_url = \"https://srv.example\"\nenrollment_token = \"t\"\nserver_public_key = \"{pk}\"\n");
        let (sk1, _) = generate_signing_keypair();
        let (sk2, _) = generate_signing_keypair();
        let pkg = |sk: &str, t: u64| serde_json::to_vec(&sign(&toml, "ACME", t, sk).unwrap()).unwrap();

        assert_eq!(inspect_package(&pkg(&sk1, 10)).unwrap().trust, "new");
        install_package(&pkg(&sk1, 10)).unwrap();
        let info = installed_info();
        assert!(info.installed && info.signed);
        assert_eq!(info.organization, "ACME");

        // Il token resta solo nei file privati; la copia pubblica per l'interfaccia non lo contiene.
        let public = std::fs::read_to_string(public_path()).unwrap();
        assert!(public.contains("enrollment_token = \"-\"") && !public.contains("enrollment_token = \"t\""));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path()), 0o600);
            assert_eq!(mode(&package_copy_path()), 0o600);
            assert_eq!(mode(&public_path()), 0o644);
            // Processo utente (file privati illeggibili): configurazione e dati del pacchetto
            // arrivano dalle copie pubbliche, senza token.
            let deny = std::fs::Permissions::from_mode(0o000);
            std::fs::set_permissions(path(), deny.clone()).unwrap();
            std::fs::set_permissions(package_copy_path(), deny).unwrap();
            if std::fs::read(path()).is_err() {
                let c = Config::load().unwrap();
                assert_eq!(c.enrollment_token, "-");
                assert_eq!(c.server_label(), "https://srv.example");
                let info = installed_info();
                assert!(info.installed && info.signed);
                assert_eq!(info.organization, "ACME");
            }
            let allow = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(path(), allow.clone()).unwrap();
            std::fs::set_permissions(package_copy_path(), allow).unwrap();
        }

        assert_eq!(inspect_package(&pkg(&sk1, 20)).unwrap().trust, "pinned");
        install_package(&pkg(&sk1, 20)).unwrap();
        assert!(install_package(&pkg(&sk1, 5)).unwrap_err().to_string().contains("err.cfg_older"));
        assert!(install_package(&pkg(&sk2, 30)).unwrap_err().to_string().contains("err.cfg_other_signer"));
        // Firma alterata.
        let mut bad: serde_json::Value = serde_json::from_slice(&pkg(&sk1, 40)).unwrap();
        bad["config"] = serde_json::Value::String(toml.replace("srv.example", "evil.example"));
        assert!(inspect_package(&serde_json::to_vec(&bad).unwrap()).is_err());

        // Passaggio a un altro server (solo amministratori): serve l'impronta giusta, la configurazione
        // precedente resta nella cartella di backup, poi il nuovo firmatario è quello di fiducia.
        assert_eq!(inspect_replacement(&pkg(&sk2, 30)).unwrap().trust, "other");
        assert_eq!(inspect_replacement(&pkg(&sk1, 30)).unwrap().trust, "pinned");
        assert!(replace_package(&pkg(&sk2, 30), "AAAA BBBB").unwrap_err().to_string().contains("err.replace_fp_mismatch"));
        assert_eq!(inspect_package(&pkg(&sk1, 21)).unwrap().trust, "pinned"); // nulla è cambiato
        let fp2 = inspect_replacement(&pkg(&sk2, 30)).unwrap().fingerprint;
        let (info2, backup) = replace_package(&pkg(&sk2, 30), &fp2.to_lowercase()).unwrap();
        assert_eq!(info2.trust, "new");
        assert!(backup.join("provisioning.pub").exists() && backup.join("kripta.toml").exists());
        assert_eq!(inspect_package(&pkg(&sk2, 31)).unwrap().trust, "pinned");
        assert!(inspect_package(&pkg(&sk1, 60)).unwrap_err().to_string().contains("err.cfg_other_signer"));
        // Chiavi ancora da consegnare al server attuale: passaggio bloccato.
        let pend = crate::company::pending_dir();
        std::fs::create_dir_all(&pend).unwrap();
        std::fs::write(pend.join("x.json"), b"{}").unwrap();
        if crate::escrow_client::pending_count(&pend) > 0 {
            let fp1 = inspect_replacement(&pkg(&sk1, 70)).unwrap().fingerprint;
            assert!(replace_package(&pkg(&sk1, 70), &fp1).unwrap_err().to_string().contains("err.replace_pending"));
        }
        std::fs::remove_file(pend.join("x.json")).unwrap();

        // Configurazione distribuita a mano dall'IT: non sostituibile con una chiave sconosciuta.
        std::fs::remove_file(dir.join("provisioning.pub")).unwrap();
        std::fs::remove_file(dir.join("kripta-config.json")).unwrap();
        assert!(install_package(&pkg(&sk1, 50)).unwrap_err().to_string().contains("err.cfg_managed"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

//! Kripta Server — archivio centralizzato delle chiavi di ripristino, registrazione delle postazioni
//! e portale Help Desk / amministrazione.
//!
//! È una libreria usata in due modi: dal binario autonomo `kripta-escrow` (server senza interfaccia
//! grafica) e dall'app Kripta nel ruolo **Server** (`kripta server …`): stesso codice, stesso formato.
//!
//! * Le postazioni si registrano con il token contenuto nel file `.kripta-config` e da quel momento
//!   sono riconosciute dal proprio certificato TLS (mTLS); possono SOLO depositare chiavi.
//! * Le chiavi arrivano già sigillate con la chiave pubblica del server e restano sigillate nel database.
//! * Il personale Help Desk accede al portale con credenziali personali; ogni visualizzazione di una
//!   chiave richiede una motivazione e viene registrata nel registro di audit.

pub mod backup;
pub mod custody;
pub mod db;
pub mod migrate;
pub mod setup;
pub mod service;
pub mod tls;
pub mod update;
pub mod web;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct PolicyCfg {
    #[serde(flatten)]
    pub policy: kripta_core::policy::Policy,
    /// Data dell'ultima modifica: le postazioni rifiutano criteri più vecchi di quelli installati.
    #[serde(default)]
    pub issued_unix: u64,
}

/// Scrive la sezione `[policy]`.
pub fn save_policy(cfg_path: &Path, p: &PolicyCfg) -> Result<()> {
    let text = std::fs::read_to_string(cfg_path)?;
    let mut doc: toml_edit::DocumentMut = text.parse()?;
    let d: toml_edit::DocumentMut = toml::to_string(p)?.parse()?;
    doc.insert("policy", toml_edit::Item::Table(d.as_table().clone()));
    write_private(cfg_path, doc.to_string().as_bytes())
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct LegacyListen {
    pub listen: String,
    pub until_unix: i64,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    /// Nome dell'organizzazione, riportato nei file di configurazione per i client.
    #[serde(default)]
    pub organization: String,
    /// Nome DNS o indirizzo IP con cui i client raggiungono il server.
    #[serde(default)]
    pub public_host: String,
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Porte precedenti ancora attive durante il periodo di transizione (cambio porta).
    #[serde(default)]
    pub legacy_listen: Vec<LegacyListen>,
    /// SQLite integrato (compatibilità 1.x); ignorato se è presente la sezione `[storage]`.
    #[serde(default = "default_db")]
    pub database: PathBuf,
    /// Archivio delle chiavi: SQLite integrato, PostgreSQL o SQL Server del cliente.
    #[serde(default)]
    pub storage: Option<db::StorageConfig>,
    /// Backup pianificati e avvisi email.
    #[serde(default)]
    pub backup: backup::BackupConfig,
    #[serde(default)]
    pub alerts: backup::AlertConfig,
    /// Criteri di protezione USB per le postazioni (console › Criteri).
    #[serde(default)]
    pub policy: PolicyCfg,
    /// File contenente la chiave privata X25519 in base64 (permessi 0600).
    pub private_key_file: PathBuf,
    /// Chiave Ed25519 per firmare i file `.kripta-config` generati dal portale.
    #[serde(default)]
    pub signing_key_file: Option<PathBuf>,
    /// Certificato e chiave TLS (PEM). Se assenti il server parla HTTP (solo dietro reverse proxy).
    #[serde(default)]
    pub tls_cert_file: Option<PathBuf>,
    #[serde(default)]
    pub tls_key_file: Option<PathBuf>,
    /// File JSON pubblico (senza segreti) letto dall'app Kripta nel ruolo Server.
    #[serde(default)]
    pub info_file: Option<PathBuf>,
    /// Hash SHA-256 (hex) dei token statici della 1.x, ancora accettati per il deposito.
    #[serde(default)]
    pub enrollment_token_sha256: Vec<String>,
    #[serde(default = "default_session")]
    pub session_minutes: u64,
    /// Se il server è dietro un reverse proxy, usa l'header X-Forwarded-For per l'audit.
    #[serde(default)]
    pub trust_forwarded_for: bool,
    /// Imposta il flag Secure sui cookie (disattivare solo in sviluppo su http).
    #[serde(default = "default_true")]
    pub secure_cookies: bool,
    /// Aggiornamenti di Kripta su questo server (console › Server).
    #[serde(default)]
    pub updates: UpdatesCfg,
    /// Percorso del file di configurazione (impostato al caricamento).
    #[serde(skip)]
    pub path: PathBuf,
}

/// Aggiornamenti del server: avviso sempre; installazione automatica facoltativa in una fascia oraria.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct UpdatesCfg {
    #[serde(default)]
    pub auto_install: bool,
    /// Ora locale (0–23) dell'installazione automatica.
    #[serde(default = "default_update_hour")]
    pub hour: u8,
}

impl Default for UpdatesCfg {
    fn default() -> Self {
        UpdatesCfg { auto_install: false, hour: default_update_hour() }
    }
}

fn default_update_hour() -> u8 {
    3
}

/// Scrive la sezione `[updates]`.
pub fn save_updates(cfg_path: &Path, u: &UpdatesCfg) -> Result<()> {
    let text = std::fs::read_to_string(cfg_path)?;
    let mut doc: toml_edit::DocumentMut = text.parse()?;
    let d: toml_edit::DocumentMut = toml::to_string(u)?.parse()?;
    doc.insert("updates", toml_edit::Item::Table(d.as_table().clone()));
    write_private(cfg_path, doc.to_string().as_bytes())
}

/// Cartella privata dei download degli aggiornamenti (accanto alla configurazione del server).
pub fn updates_dir(config_path: &Path) -> PathBuf {
    match config_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join("updates"),
        _ => default_dir().join("updates"),
    }
}

fn default_listen() -> String {
    "0.0.0.0:443".into()
}
fn default_db() -> PathBuf {
    "kripta-escrow.db".into()
}
fn default_session() -> u64 {
    30
}
fn default_true() -> bool {
    true
}

impl Config {
    /// Archivio effettivo (sezione `[storage]` oppure il file SQLite della 1.x).
    pub fn storage(&self) -> db::StorageConfig {
        match &self.storage {
            Some(s) if s.kind != db::Kind::Sqlite || !s.path.as_os_str().is_empty() => s.clone(),
            Some(s) => db::StorageConfig { path: self.database.clone(), ..s.clone() },
            None => db::StorageConfig::sqlite(&self.database),
        }
    }

    pub fn dir(&self) -> PathBuf {
        self.path.parent().map(Path::to_path_buf).unwrap_or_default()
    }
}

/// Cartella predefinita del server (configurazione, chiavi, database), accessibile solo agli amministratori.
pub fn default_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
        PathBuf::from(base).join("Kripta").join("Server")
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/Kripta/Server")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/etc/kripta/server")
    }
}

/// File informativo pubblico predefinito (leggibile da tutti gli utenti: nessun segreto).
pub fn default_info_file() -> PathBuf {
    default_dir().parent().map(|p| p.join("server-info.json")).unwrap_or_else(|| "server-info.json".into())
}

pub fn default_config_path() -> PathBuf {
    default_dir().join("kripta-escrow.toml")
}

pub fn load_config(path: &Path) -> Result<Config> {
    let s = std::fs::read_to_string(path).with_context(|| format!("lettura configurazione {}", path.display()))?;
    let mut c: Config = toml::from_str(&s).with_context(|| format!("configurazione non valida {}", path.display()))?;
    // I percorsi relativi sono relativi alla cartella della configurazione.
    let base = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let fix = |p: &mut PathBuf| {
        if p.is_relative() && p.as_os_str() != ":memory:" {
            *p = base.join(&*p);
        }
    };
    fix(&mut c.database);
    fix(&mut c.private_key_file);
    if let Some(st) = c.storage.as_mut() {
        fix(&mut st.path);
        for p in [&mut st.password_file, &mut st.ca_file].into_iter().flatten() {
            fix(p);
        }
    }
    c.backup.resolve(&base);
    for p in [&mut c.signing_key_file, &mut c.tls_cert_file, &mut c.tls_key_file, &mut c.info_file].into_iter().flatten() {
        fix(p);
    }
    c.path = path.to_path_buf();
    Ok(c)
}

/// Aggiorna porta principale e porte in dismissione nel file di configurazione (commenti preservati).
pub fn save_network(path: &Path, listen: &str, legacy: &[(String, i64)]) -> Result<()> {
    if path.as_os_str().is_empty() || listen.is_empty() {
        return Ok(());
    }
    let text = std::fs::read_to_string(path)?;
    let mut doc: toml_edit::DocumentMut = text.parse()?;
    doc["listen"] = toml_edit::value(listen);
    let mut arr = toml_edit::ArrayOfTables::new();
    for (a, u) in legacy {
        let mut t = toml_edit::Table::new();
        t["listen"] = toml_edit::value(a.as_str());
        t["until_unix"] = toml_edit::value(*u);
        arr.push(t);
    }
    doc.remove("legacy_listen");
    if !arr.is_empty() {
        doc.insert("legacy_listen", toml_edit::Item::ArrayOfTables(arr));
    }
    let new = doc.to_string();
    if new != text {
        write_private(path, new.as_bytes())?;
    }
    Ok(())
}

/// Scrittura atomica: i permessi valgono fin dalla creazione del file temporaneo, prima che vi
/// venga scritto il contenuto (nessun istante in cui un altro utente possa leggerlo).
fn write_mode(path: &Path, data: &[u8], _mode: u32) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(_mode);
    }
    let mut f = o.open(&tmp).with_context(|| format!("scrittura di {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(_mode))?;
    }
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Scrive un file leggibile solo dall'amministratore (0600 su Unix; su Windows eredita
/// l'ACL ristretta della cartella del server).
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    write_mode(path, data, 0o600)
}

/// Scrive un file leggibile da tutti (nessun segreto).
pub fn write_public(path: &Path, data: &[u8]) -> Result<()> {
    write_mode(path, data, 0o644)
}

/// Data leggibile (UTC) per commenti e audit, senza dipendenze esterne.
pub fn fmt_date(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // Algoritmo civil_from_days (H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", secs / 3600, secs % 3600 / 60)
}

/// Restringe la cartella del server ai soli amministratori.
pub(crate) fn secure_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    {
        // ProgramData concede la lettura agli utenti: si rimuove l'ereditarietà e si lasciano
        // solo SYSTEM e Administrators (SID, indipendenti dalla lingua di Windows).
        let d = dir.display().to_string();
        let out = std::process::Command::new("icacls")
            .args([&d, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])
            .output()?;
        if !out.status.success() {
            bail!("icacls: {}", String::from_utf8_lossy(&out.stderr));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- configurazione iniziale

pub struct InitOptions {
    pub dir: PathBuf,
    pub info_file: PathBuf,
    /// Nomi DNS / indirizzi IP del server (il primo è quello scritto nelle configurazioni client).
    pub hosts: Vec<String>,
    pub port: u16,
    pub organization: String,
    pub admin_user: String,
    pub admin_password: String,
    /// Archivio: None = SQLite integrato. Per PostgreSQL / SQL Server la password va in `password`
    /// e viene salvata in `db-password` (permessi 0600).
    pub storage: Option<db::StorageConfig>,
}

/// Esegue un'operazione asincrona da codice sincrono, in un thread con un runtime proprio
/// (funziona anche se il chiamante è già dentro un runtime tokio).
pub fn block_on<F, T>(f: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>> + Send + 'static,
    T: Send + 'static,
{
    std::thread::spawn(move || tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(f))
        .join()
        .map_err(|_| anyhow::anyhow!("errore interno"))?
}

#[derive(Debug, Serialize)]
pub struct InitSummary {
    pub config_path: PathBuf,
    pub fingerprint: String,
    pub signing_fingerprint: String,
    pub public_key: String,
    pub private_key_file: PathBuf,
    pub listen: String,
}

/// Prepara un server completo: chiavi, certificato TLS, configurazione, database, primo amministratore.
pub fn init(o: &InitOptions) -> Result<InitSummary> {
    let hosts: Vec<String> = o.hosts.iter().map(|h| h.trim().to_string()).filter(|h| !h.is_empty()).collect();
    if hosts.is_empty() {
        bail!("indicare almeno un nome o indirizzo del server (--host)");
    }
    if o.port == 0 {
        bail!("porta non valida");
    }
    if o.admin_user.trim().is_empty() {
        bail!("indicare l'utente amministratore");
    }
    if o.admin_password.len() < 12 {
        bail!("la password dell'amministratore deve contenere almeno 12 caratteri");
    }
    let cfg_path = o.dir.join("kripta-escrow.toml");
    if cfg_path.exists() {
        bail!("esiste già una configurazione in {}: per ripartire da zero spostarla altrove", cfg_path.display());
    }
    // Database del cliente: prova di connessione (e creazione dello schema) prima di scrivere qualsiasi file.
    let external = o.storage.clone().filter(|s| s.kind != db::Kind::Sqlite);
    if let Some(st) = &external {
        if st.host.trim().is_empty() || st.database.trim().is_empty() || st.user.trim().is_empty() {
            bail!("database del cliente: indicare server, nome del database e utente");
        }
        let st2 = st.clone();
        block_on(async move { db::Db::test(&st2).await }).context("connessione al database del cliente")?;
    }
    secure_dir(&o.dir)?;

    let (sk, pk) = kripta_core::escrow::generate_keypair();
    write_private(&o.dir.join("private.key"), sk.as_bytes())?;
    let (sign_sk, sign_pk) = kripta_core::provision::generate_signing_keypair();
    write_private(&o.dir.join("signing.key"), sign_sk.as_bytes())?;
    let id = kripta_core::identity::generate_server(&hosts).context("generazione del certificato TLS")?;
    write_public(&o.dir.join("tls-cert.pem"), id.cert_pem.as_bytes())?;
    write_private(&o.dir.join("tls-key.pem"), id.key_pem.as_bytes())?;

    let listen = format!("0.0.0.0:{}", o.port);
    let q = |s: &str| toml::Value::String(s.to_string()).to_string();
    let text = format!(
        "# Kripta Server — configurazione creata il {date}\n\
         # Le chiavi in questa cartella sono riservate: private.key decifra le chiavi di ripristino,\n\
         # signing.key firma i file di configurazione per i client. Fare una copia di private.key in un\n\
         # luogo sicuro e separato: senza di essa le chiavi archiviate (e i backup) non sono recuperabili.\n\
         organization = {org}\n\
         public_host = {host}\n\
         listen = {listen}\n\
         database = \"kripta-escrow.db\"\n\
         private_key_file = \"private.key\"\n\
         signing_key_file = \"signing.key\"\n\
         tls_cert_file = \"tls-cert.pem\"\n\
         tls_key_file = \"tls-key.pem\"\n\
         info_file = {info}\n\
         session_minutes = 30\n\
         secure_cookies = true\n",
        date = fmt_date(db::now()),
        org = q(&o.organization),
        host = q(&hosts[0]),
        listen = q(&listen),
        info = q(&o.info_file.display().to_string()),
    );
    let mut text = text;
    if let Some(st) = &external {
        write_private(&o.dir.join("db-password"), st.password.clone().unwrap_or_default().as_bytes())?;
        let kind = if st.kind == db::Kind::Postgres { "postgres" } else { "sqlserver" };
        let tls = match st.tls {
            db::DbTls::Disable => "disable",
            db::DbTls::Require => "require",
            db::DbTls::Verify => "verify",
        };
        text.push_str(&format!(
            "\n# Archivio delle chiavi: database del cliente (il backup del database è a cura del cliente;\n\
             # i backup Kripta qui sotto restano disponibili come copia aggiuntiva).\n\
             [storage]\nkind = \"{kind}\"\nhost = {}\nport = {}\ndatabase = {}\nuser = {}\npassword_file = \"db-password\"\ntls = \"{tls}\"\n",
            q(st.host.trim()),
            if st.port == 0 { db::StorageConfig::default_port(st.kind) } else { st.port },
            q(st.database.trim()),
            q(st.user.trim()),
        ));
        if let Some(ca) = &st.ca_file {
            text.push_str(&format!("ca_file = {}\n", q(&ca.display().to_string())));
        }
    }
    text.push_str(&format!(
        "\n# Backup giornaliero, sigillato con la chiave pubblica del server (si legge solo con private.key).\n\
         # Destinazione predefinita: cartella sullo stesso disco del server. Configurare una destinazione\n\
         # esterna (cartella di rete, S3, SFTP) dalla console: Backup.\n\
         [backup]\nenabled = {}\ntime = \"02:00\"\ndestination = \"folder\"\nkeep_daily = 7\nkeep_weekly = 4\nkeep_monthly = 12\n",
        external.is_none()
    ));
    write_private(&cfg_path, text.as_bytes())?;

    let cfg = load_config(&cfg_path)?;
    let storage = cfg.storage();
    let (admin, pw, hosts_s, port) = (o.admin_user.trim().to_string(), o.admin_password.clone(), hosts.join(","), o.port);
    block_on(async move {
        let database = db::Db::connect(storage).await?;
        database.upsert_user(&admin, &web::hash_password(&pw)?, "admin").await?;
        database.audit("setup", "server-init", &hosts_s, &format!("porta {port}"), "").await?;
        database.audit("setup", "user-add", &admin, "admin", "").await?;
        Ok(())
    })?;
    #[cfg(unix)]
    if cfg.storage().kind == db::Kind::Sqlite {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&cfg.database, std::fs::Permissions::from_mode(0o600));
    }

    let summary = InitSummary {
        config_path: cfg_path,
        fingerprint: id.fingerprint,
        signing_fingerprint: kripta_core::provision::fingerprint(&sign_pk),
        public_key: pk,
        private_key_file: cfg.private_key_file.clone(),
        listen,
    };
    let info = serde_json::json!({
        "organization": o.organization,
        "public_host": hosts[0],
        "listen": summary.listen,
        "port": o.port,
        "legacy": [],
        "tls": true,
        "fingerprint": summary.fingerprint,
        "signing_fingerprint": summary.signing_fingerprint,
        "public_key": summary.public_key,
        "config_path": summary.config_path,
        "storage": cfg.storage().describe(),
        "updated_unix": db::now(),
    });
    if let Some(parent) = o.info_file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_public(&o.info_file, &serde_json::to_vec_pretty(&info)?)?;
    Ok(summary)
}

// ---------------------------------------------------------------- riga di comando

const USAGE: &str = "Uso: kripta-escrow [--config file] <comando>
  init --host <nome[,altro]> [--port 443] [--org nome] [--admin utente] [--dir cartella] [--service]
       [--db postgres|sqlserver --db-host H [--db-port P] --db-name N --db-user U [--db-tls require|verify|disable] [--db-ca file]]
                                  configurazione iniziale completa (password del database: KRIPTA_DB_PASSWORD o richiesta)
  serve [--setup-if-missing [--setup-port 443]]
                                  avvia il server; se non è configurato, prima la configurazione dal browser
  setup-code                      codice per la configurazione dal browser (server non ancora configurato)
  migrate-from <indirizzo[:porta]> [--user admin] [--fingerprint \"AA:BB:…\"] [--service]
                                  importa un altro server Kripta (che poi cancella i propri dati)
  backup now|list                 backup immediato / elenco dei backup sulla destinazione
  backup verify <file.kbk>        apre e verifica un backup
  backup restore <file.kbk>       ripristina un backup nell'archivio configurato (deve essere vuoto)
  storage test                    prova la connessione all'archivio
  storage migrate --db … (come init)   copia tutti i dati su un nuovo database e aggiorna la configurazione
  key export [--threshold 2 --shares 3] --html <file>   fogli di custodia della chiave privata
  key restore --share \"…\" --share \"…\" [--out private.key]   ricostruisce la chiave privata dalle quote
  service install|uninstall       servizio di sistema (systemd, launchd, servizio Windows)
  user-add <utente> [admin]       crea/aggiorna un operatore Help Desk
  user-disable <utente>           disattiva un operatore
  keygen | token | keygen-sign    generazione manuale di chiavi e token (configurazioni 1.x)
  sign-config <client.toml> <chiave_firma> [organizzazione] [uscita]
  update [--check]                controlla se è disponibile una versione più recente di Kripta
  update --install [--yes]        scarica, verifica e installa l'ultima versione (servizio riavviato)
  update --auto on|off [--hour 3] installazione automatica nella fascia oraria indicata (ora locale)";

fn take_opt(args: &mut Vec<String>, name: &str) -> Result<Option<String>> {
    if let Some(i) = args.iter().position(|a| a == name) {
        if i + 1 >= args.len() {
            bail!("{name} richiede un valore");
        }
        let v = args.remove(i + 1);
        args.remove(i);
        return Ok(Some(v));
    }
    Ok(None)
}

fn take_flag(args: &mut Vec<String>, name: &str) -> bool {
    if let Some(i) = args.iter().position(|a| a == name) {
        args.remove(i);
        return true;
    }
    false
}

fn read_password(prompt: &str) -> Result<String> {
    // KRIPTA_ESCROW_PASSWORD consente l'automazione (provisioning) senza terminale.
    if let Ok(p) = std::env::var("KRIPTA_ESCROW_PASSWORD") {
        return Ok(p);
    }
    let pw = rpassword::prompt_password(prompt)?;
    let pw2 = rpassword::prompt_password("Conferma password: ")?;
    if pw != pw2 {
        bail!("le password non coincidono");
    }
    Ok(pw)
}

/// Opzioni `--db …` della riga di comando → archivio (None = SQLite integrato).
pub fn take_storage(args: &mut Vec<String>) -> Result<Option<db::StorageConfig>> {
    let Some(kind) = take_opt(args, "--db")? else { return Ok(None) };
    let kind = match kind.as_str() {
        "postgres" | "postgresql" => db::Kind::Postgres,
        "sqlserver" | "mssql" => db::Kind::Sqlserver,
        "sqlite" => return Ok(None),
        _ => bail!("--db: postgres, sqlserver o sqlite"),
    };
    let host = take_opt(args, "--db-host")?.context("indicare --db-host")?;
    let port = take_opt(args, "--db-port")?.map(|p| p.parse()).transpose().context("--db-port non valida")?.unwrap_or(db::StorageConfig::default_port(kind));
    let database = take_opt(args, "--db-name")?.context("indicare --db-name")?;
    let user = take_opt(args, "--db-user")?.context("indicare --db-user")?;
    let tls = match take_opt(args, "--db-tls")?.as_deref() {
        None | Some("require") => db::DbTls::Require,
        Some("verify") => db::DbTls::Verify,
        Some("disable") => db::DbTls::Disable,
        Some(_) => bail!("--db-tls: require, verify o disable"),
    };
    let ca_file = take_opt(args, "--db-ca")?.map(PathBuf::from);
    let password = match std::env::var("KRIPTA_DB_PASSWORD") {
        Ok(p) => p,
        Err(_) => rpassword::prompt_password(format!("Password del database per {user}: "))?,
    };
    Ok(Some(db::StorageConfig { kind, path: PathBuf::new(), host, port, database, user, password_file: None, password: Some(password), tls, ca_file }))
}

/// Scrive la sezione `[storage]` (e il file della password) nella configurazione del server.
pub fn save_storage(cfg_path: &Path, st: &db::StorageConfig) -> Result<()> {
    let dir = cfg_path.parent().map(Path::to_path_buf).unwrap_or_default();
    let text = std::fs::read_to_string(cfg_path)?;
    let mut doc: toml_edit::DocumentMut = text.parse()?;
    let mut t = toml_edit::Table::new();
    match st.kind {
        db::Kind::Sqlite => {
            t["kind"] = toml_edit::value("sqlite");
            t["path"] = toml_edit::value(st.path.display().to_string());
        }
        _ => {
            write_private(&dir.join("db-password"), st.password.clone().unwrap_or_default().as_bytes())?;
            t["kind"] = toml_edit::value(if st.kind == db::Kind::Postgres { "postgres" } else { "sqlserver" });
            t["host"] = toml_edit::value(st.host.trim());
            t["port"] = toml_edit::value(st.port as i64);
            t["database"] = toml_edit::value(st.database.trim());
            t["user"] = toml_edit::value(st.user.trim());
            t["password_file"] = toml_edit::value("db-password");
            t["tls"] = toml_edit::value(match st.tls {
                db::DbTls::Disable => "disable",
                db::DbTls::Require => "require",
                db::DbTls::Verify => "verify",
            });
            if let Some(ca) = &st.ca_file {
                t["ca_file"] = toml_edit::value(ca.display().to_string());
            }
        }
    }
    doc.insert("storage", toml_edit::Item::Table(t));
    write_private(cfg_path, doc.to_string().as_bytes())
}

/// Scrive le sezioni `[backup]` e `[alerts]` nella configurazione del server (commenti preservati).
pub fn save_backup(cfg_path: &Path, b: &backup::BackupConfig, a: &backup::AlertConfig) -> Result<()> {
    let text = std::fs::read_to_string(cfg_path)?;
    let mut doc: toml_edit::DocumentMut = text.parse()?;
    let section = |v: String| -> Result<toml_edit::Item> {
        let d: toml_edit::DocumentMut = v.parse()?;
        Ok(toml_edit::Item::Table(d.as_table().clone()))
    };
    doc.insert("backup", section(toml::to_string(b)?)?);
    doc.insert("alerts", section(toml::to_string(a)?)?);
    write_private(cfg_path, doc.to_string().as_bytes())
}

fn read_key(path: &Path) -> Result<String> {
    Ok(std::fs::read_to_string(path).with_context(|| format!("lettura {}", path.display()))?.trim().to_string())
}

fn public_key_of(private_b64: &str) -> Result<String> {
    use base64::Engine;
    let sk = kripta_core::escrow::parse_secret_key(private_b64)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(sk.public_key().as_bytes()))
}

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .try_init();
}

/// Avvia il server e lo arresta con Ctrl-C / SIGTERM.
pub fn run_server(config_path: &Path) -> Result<()> {
    init_tracing();
    let cfg = load_config(config_path)?;
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let r = rt.block_on(web::serve(cfg, async {
        #[cfg(unix)]
        {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM");
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }));
    // Server migrato su un'altra macchina: chiusi i file (archivio compreso), si cancella tutto.
    drop(rt);
    migrate::post_exit_cleanup();
    r
}

/// File informativo pubblico per una configurazione (quello predefinito per la cartella di sistema).
fn info_file_for(config_path: &Path) -> PathBuf {
    if config_path == default_config_path() {
        default_info_file()
    } else {
        config_path.with_file_name("server-info.json")
    }
}

/// Punto d'ingresso della riga di comando. `exe_prefix`: argomenti che precedono i comandi del
/// server nell'eseguibile corrente (`[]` per `kripta-escrow`, `["server"]` per l'app Kripta),
/// usati per registrare il servizio di sistema.
pub fn run_cli(mut args: Vec<String>, exe_prefix: &[&str]) -> Result<()> {
    let explicit = take_opt(&mut args, "--config")?.map(PathBuf::from);
    let config_path = explicit.clone().unwrap_or_else(|| {
        let local = PathBuf::from("kripta-escrow.toml");
        if local.exists() {
            local
        } else {
            default_config_path()
        }
    });

    match args.first().map(String::as_str) {
        Some("init") => {
            let hosts = take_opt(&mut args, "--host")?.context("indicare --host <nome o indirizzo del server>")?;
            let port: u16 = take_opt(&mut args, "--port")?.map(|p| p.parse()).transpose().context("porta non valida")?.unwrap_or(443);
            let org = take_opt(&mut args, "--org")?.unwrap_or_default();
            let admin = take_opt(&mut args, "--admin")?.unwrap_or_else(|| "admin".into());
            let dir = take_opt(&mut args, "--dir")?.map(PathBuf::from).or(explicit.as_ref().and_then(|p| p.parent().map(Path::to_path_buf)));
            let with_service = take_flag(&mut args, "--service");
            let storage = take_storage(&mut args)?;
            let (dir, info) = match dir {
                Some(d) => (d.clone(), d.join("server-info.json")),
                None => (default_dir(), default_info_file()),
            };
            let pw = read_password(&format!("Password per l'amministratore {admin} (min. 12 caratteri): "))?;
            let s = init(&InitOptions {
                dir,
                info_file: info,
                hosts: hosts.split(',').map(str::to_string).collect(),
                port,
                organization: org,
                admin_user: admin,
                admin_password: pw,
                storage,
            })?;
            println!("Kripta Server configurato.");
            println!("  Configurazione:        {}", s.config_path.display());
            println!("  In ascolto su:         {}", s.listen);
            println!("  Impronta certificato:  {}", s.fingerprint);
            println!("  Impronta firma config: {}", s.signing_fingerprint);
            println!();
            println!("IMPORTANTE: copiare {} in un luogo sicuro e separato.", s.private_key_file.display());
            println!("Senza questa chiave le chiavi di ripristino archiviate non sono recuperabili.");
            if with_service {
                service::install(&std::env::current_exe()?, exe_prefix, &s.config_path, port)?;
                println!("Servizio di sistema installato e avviato.");
            } else {
                println!("Avvio: kripta-escrow --config \"{}\" serve  (oppure: service install)", s.config_path.display());
            }
        }
        Some("serve") => {
            if take_flag(&mut args, "--setup-if-missing") && !config_path.exists() {
                let port = take_opt(&mut args, "--setup-port")?.map(|p| p.parse()).transpose().context("porta non valida")?.unwrap_or(443);
                setup::run(&config_path, &info_file_for(&config_path), port)?;
            }
            run_server(&config_path)?
        }
        Some("setup-code") => {
            if config_path.exists() {
                bail!("il server è già configurato ({})", config_path.display());
            }
            let dir = config_path.parent().map(Path::to_path_buf).unwrap_or_default();
            println!("{}", setup::ensure_code(&dir)?);
        }
        Some("migrate-from") => {
            let user = take_opt(&mut args, "--user")?.unwrap_or_else(|| "admin".into());
            let given = take_opt(&mut args, "--fingerprint")?;
            let with_service = take_flag(&mut args, "--service");
            let address = args.get(1).context("uso: migrate-from <indirizzo[:porta]> [--user admin] [--fingerprint …]")?.clone();
            let p = block_on({
                let a = address.clone();
                async move { migrate::probe(&a).await }
            })?;
            println!("Vecchio server: {} — {} (versione {})", p.address, if p.organization.is_empty() { "—" } else { &p.organization }, p.server_version);
            println!("Impronta del certificato: {}", p.fingerprint);
            let fingerprint = match given {
                Some(f) => {
                    if kripta_core::identity::normalize_fingerprint(&f).as_deref() != Some(p.fingerprint.as_str()) {
                        bail!("l'impronta del vecchio server non corrisponde a quella indicata: migrazione annullata");
                    }
                    p.fingerprint.clone()
                }
                None => {
                    use std::io::{IsTerminal, Write};
                    if !std::io::stdin().is_terminal() {
                        bail!("confermare l'impronta con --fingerprint \"…\"");
                    }
                    print!("L'impronta coincide con quella mostrata nella console del vecchio server (scheda Server)? [s/N] ");
                    std::io::stdout().flush()?;
                    let mut a = String::new();
                    std::io::stdin().read_line(&mut a)?;
                    if !matches!(a.trim().to_lowercase().as_str(), "s" | "si" | "sì" | "y" | "yes") {
                        bail!("migrazione annullata");
                    }
                    p.fingerprint.clone()
                }
            };
            let password = match std::env::var("KRIPTA_ESCROW_PASSWORD") {
                Ok(p) => p,
                Err(_) => rpassword::prompt_password(format!("Password dell'amministratore {user} del vecchio server: "))?,
            };
            let o = migrate::PullOptions {
                address,
                fingerprint,
                username: user,
                password,
                dir: config_path.parent().map(Path::to_path_buf).unwrap_or_default(),
                info_file: info_file_for(&config_path),
            };
            let s = block_on(async move { migrate::pull(&o, &|m| println!("  {m}")).await })?;
            println!("Migrazione completata: {} record importati ({}).", s.records, s.organization);
            println!("  Configurazione:        {}", s.config_path.display());
            println!("  Indirizzo per i client: {}:{}", s.public_host, s.port);
            println!("  Impronta certificato:  {}", s.fingerprint);
            println!("  Vecchio server:        {}", if s.source_wiped { "dati cancellati" } else { "NON cancellato (vedi sotto)" });
            for w in &s.warnings {
                println!("ATTENZIONE: {w}");
            }
            if with_service {
                service::install(&std::env::current_exe()?, exe_prefix, &s.config_path, s.port)?;
                println!("Servizio di sistema installato e avviato.");
            }
        }
        Some("service") => match args.get(1).map(String::as_str) {
            Some("install") => {
                let cfg = load_config(&config_path)?;
                let port = cfg.listen.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(443);
                service::install(&std::env::current_exe()?, exe_prefix, &config_path, port)?;
                println!("Servizio di sistema installato e avviato.");
            }
            Some("uninstall") => {
                service::uninstall()?;
                println!("Servizio di sistema rimosso.");
            }
            #[cfg(windows)]
            Some("run") => service::windows::run(config_path)?,
            _ => bail!("uso: service install|uninstall"),
        },
        Some("keygen") => {
            let (sk, pk) = kripta_core::escrow::generate_keypair();
            println!("# Salvare la chiave PRIVATA in un file protetto (es. /etc/kripta-escrow/private.key, permessi 0600):");
            println!("{sk}");
            println!();
            println!("# Chiave PUBBLICA da distribuire nella configurazione dei client (server_public_key):");
            println!("{pk}");
        }
        Some("token") => {
            let mut b = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
            let token = hex::encode(b);
            println!("# Token da distribuire ai client (enrollment_token):");
            println!("{token}");
            println!();
            println!("# Valore da aggiungere a enrollment_token_sha256 nella configurazione del server:");
            println!("{}", web::sha256_hex(token.as_bytes()));
            println!();
            println!("# Nella 2.0 i token si creano dal portale (Amministrazione › Token), con scadenza e numero di utilizzi.");
        }
        Some("keygen-sign") => {
            let (sk, pk) = kripta_core::provision::generate_signing_keypair();
            println!("# Chiave PRIVATA di firma della configurazione (conservarla offline o in un file 0600):");
            println!("{sk}");
            println!();
            println!("# Chiave PUBBLICA (facoltativa: da incorporare nella build con KRIPTA_PROVISIONING_KEYS):");
            println!("{pk}");
            println!();
            println!("# Impronta da comunicare all'Help Desk per la verifica alla prima importazione:");
            println!("{}", kripta_core::provision::fingerprint(&pk));
        }
        Some("sign-config") => {
            let usage = "uso: sign-config <client.toml> <file_chiave_firma> [organizzazione] [uscita.kripta-config]";
            let toml_path = PathBuf::from(args.get(1).context(usage)?);
            let key_path = PathBuf::from(args.get(2).context(usage)?);
            let org = args.get(3).cloned().unwrap_or_default();
            let out = args.get(4).map(PathBuf::from).unwrap_or_else(|| toml_path.with_extension("kripta-config"));
            let config = std::fs::read_to_string(&toml_path).with_context(|| format!("lettura {}", toml_path.display()))?;
            let v: toml::Value = toml::from_str(&config).context("client.toml non valido")?;
            let has = |k: &str| v.get(k).and_then(|x| x.as_str()).is_some_and(|s| !s.is_empty());
            if !(has("server_url") || has("server_host")) {
                bail!("campo obbligatorio mancante in client.toml: server_host (o server_url)");
            }
            for k in ["enrollment_token", "server_public_key"] {
                if !has(k) {
                    bail!("campo obbligatorio mancante in client.toml: {k}");
                }
            }
            kripta_core::escrow::parse_public_key(v["server_public_key"].as_str().unwrap())
                .context("server_public_key non valida")?;
            let key = std::fs::read_to_string(&key_path).with_context(|| format!("lettura {}", key_path.display()))?;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
            let pkg = kripta_core::provision::sign(&config, &org, now, key.trim()).context("chiave di firma non valida")?;
            // il pacchetto contiene il token di registrazione
            write_private(&out, &serde_json::to_vec_pretty(&pkg)?)?;
            println!("Pacchetto firmato: {}", out.display());
            println!("Impronta del firmatario: {}", pkg.fingerprint());
        }
        Some("user-add") => {
            let cfg = load_config(&config_path)?;
            let user = args.get(1).context("uso: user-add <utente> [admin]")?.clone();
            let role = if args.get(2).map(String::as_str) == Some("admin") { "admin" } else { "helpdesk" };
            let pw = read_password(&format!("Password per {user}: "))?;
            if pw.len() < 12 {
                bail!("la password deve contenere almeno 12 caratteri");
            }
            let hash = web::hash_password(&pw)?;
            let u = user.clone();
            block_on(async move {
                let db = db::Db::connect(cfg.storage()).await?;
                db.upsert_user(&u, &hash, role).await?;
                db.audit("cli", "user-add", &u, role, "").await
            })?;
            println!("Operatore '{user}' ({role}) salvato.");
        }
        Some("user-disable") => {
            let cfg = load_config(&config_path)?;
            let user = args.get(1).context("uso: user-disable <utente>")?.clone();
            let u = user.clone();
            block_on(async move {
                let db = db::Db::connect(cfg.storage()).await?;
                db.disable_user(&u).await?;
                db.audit("cli", "user-disable", &u, "", "").await
            })?;
            println!("Operatore '{user}' disattivato.");
        }
        Some("backup") => {
            let cfg = load_config(&config_path)?;
            match args.get(1).map(String::as_str) {
                Some("now") => {
                    let sk = read_key(&cfg.private_key_file)?;
                    let pk = public_key_of(&sk)?;
                    let c = cfg.clone();
                    let r = block_on(async move {
                        let db = db::Db::connect(c.storage()).await?;
                        backup::run(&db, &c, &pk, &sk, "manuale (riga di comando)").await
                    })?;
                    println!("Backup completato: {} ({} record, {} byte) su {}", r.file, r.records, r.size, cfg.backup.describe());
                    for d in r.deleted {
                        println!("  rimosso dalla rotazione: {d}");
                    }
                }
                Some("list") => {
                    let b = cfg.backup.clone();
                    let names = block_on(async move { backup::list(&b).await })?;
                    println!("{} backup su {}:", names.len(), cfg.backup.describe());
                    for n in names {
                        println!("  {n}");
                    }
                }
                Some("verify") => {
                    let file = PathBuf::from(args.get(2).context("uso: backup verify <file.kbk>")?);
                    let data = std::fs::read(&file)?;
                    let (m, _) = backup::open(&data, &read_key(&cfg.private_key_file)?)?;
                    println!("Backup valido: creato il {}, {} record, archivio di origine: {}", m.created, m.records, m.storage);
                    for (t, n) in m.tables {
                        println!("  {t}: {n}");
                    }
                }
                Some("restore") => {
                    let file = PathBuf::from(args.get(2).context("uso: backup restore <file.kbk>")?);
                    let data = std::fs::read(&file)?;
                    let sk = read_key(&cfg.private_key_file)?;
                    let storage = cfg.storage();
                    println!("Ripristino in: {}", storage.describe());
                    let m = block_on(async move {
                        let db = db::Db::connect(storage).await?;
                        let m = backup::restore_into(&db, &data, &sk).await?;
                        db.audit("cli", "backup-restored", &m.created, &format!("{} record", m.records), "").await?;
                        Ok(m)
                    })?;
                    println!("Ripristino completato: backup del {}, {} record.", m.created, m.records);
                }
                _ => bail!("uso: backup now|list|verify <file>|restore <file>"),
            }
        }
        Some("storage") => {
            let cfg = load_config(&config_path)?;
            match args.get(1).map(String::as_str) {
                Some("test") => {
                    let st = cfg.storage();
                    println!("{}", block_on(async move { db::Db::test(&st).await })?);
                }
                Some("migrate") => {
                    let mut rest = args[2..].to_vec();
                    let target = match take_storage(&mut rest)? {
                        Some(t) => t,
                        None => {
                            let p = take_opt(&mut rest, "--sqlite")?.context("indicare --db postgres|sqlserver … oppure --sqlite <file>")?;
                            db::StorageConfig::sqlite(PathBuf::from(p))
                        }
                    };
                    println!("ATTENZIONE: arrestare il servizio Kripta Server prima della migrazione.");
                    let (src, dst) = (cfg.storage(), target.clone());
                    let n = block_on(async move {
                        let from = db::Db::connect(src).await?;
                        let to = db::Db::connect(dst).await?;
                        let data = from.export_all().await?;
                        to.import_all(&data).await?;
                        if from.counts().await? != to.counts().await? {
                            bail!("i conteggi non coincidono dopo la copia");
                        }
                        let n: usize = data.iter().map(|(_, r)| r.len()).sum();
                        to.audit("cli", "storage-migrated", &to.cfg.describe(), &format!("da {} · {n} record", from.cfg.describe()), "").await?;
                        Ok(n)
                    })?;
                    save_storage(&config_path, &target)?;
                    println!("Migrazione completata: {n} record copiati in {}.", target.describe());
                    println!("Configurazione aggiornata. Riavviare il servizio. Il vecchio archivio non è stato modificato.");
                }
                _ => bail!("uso: storage test | storage migrate --db … | storage migrate --sqlite <file>"),
            }
        }
        Some("key") => match args.get(1).map(String::as_str) {
            Some("export") => {
                let cfg = load_config(&config_path)?;
                let k: u8 = take_opt(&mut args, "--threshold")?.map(|v| v.parse()).transpose()?.unwrap_or(2);
                let n: u8 = take_opt(&mut args, "--shares")?.map(|v| v.parse()).transpose()?.unwrap_or(3);
                let out = PathBuf::from(take_opt(&mut args, "--html")?.context("indicare --html <file da stampare>")?);
                let c = custody::sheets(&cfg.private_key_file, &cfg.organization, k, n)?;
                write_private(&out, custody::html(&c).as_bytes())?;
                block_on({
                    let st = cfg.storage();
                    async move { db::Db::connect(st).await?.audit("cli", "key-exported", &format!("{k} su {n}"), "fogli HTML", "").await }
                })?;
                println!("Fogli di custodia ({k} su {n}) scritti in {}.", out.display());
                println!("Stamparli e poi CANCELLARE il file: contiene la chiave privata del server.");
            }
            Some("restore") => {
                let mut shares = vec![];
                while let Some(s) = take_opt(&mut args, "--share")? {
                    shares.push(s);
                }
                if shares.is_empty() {
                    bail!("indicare le quote con --share \"KRIPTA-SHARE-1-…\" (una per opzione)");
                }
                let (sk, pk) = custody::restore(&shares)?;
                let out = take_opt(&mut args, "--out")?.map(PathBuf::from).unwrap_or_else(|| PathBuf::from("private.key"));
                if out.exists() {
                    bail!("{} esiste già: indicare un altro file con --out", out.display());
                }
                write_private(&out, sk.as_bytes())?;
                println!("Chiave privata ricostruita in {} (chiave pubblica {pk}).", out.display());
            }
            _ => bail!("uso: key export --html <file> | key restore --share … --share …"),
        },
        Some("update") => {
            if let Some(v) = take_opt(&mut args, "--auto")? {
                let hour = take_opt(&mut args, "--hour")?;
                let mut cfg = load_config(&config_path)?;
                cfg.updates.auto_install = match v.as_str() {
                    "on" | "si" | "sì" | "yes" => true,
                    "off" | "no" => false,
                    _ => bail!("--auto on|off"),
                };
                if let Some(h) = hour {
                    cfg.updates.hour = h.parse::<u8>().ok().filter(|h| *h < 24).context("--hour: 0–23")?;
                }
                save_updates(&config_path, &cfg.updates)?;
                println!(
                    "Installazione automatica degli aggiornamenti: {}{}. Riavviare il servizio del server per applicare.",
                    if cfg.updates.auto_install { "attiva" } else { "disattivata" },
                    if cfg.updates.auto_install { format!(" (alle {:02}:00)", cfg.updates.hour) } else { String::new() }
                );
            } else {
                update::cli(&args[1..], &updates_dir(&config_path))?;
            }
        }
        // Strumenti di rilascio (non documentati): firma dell'elenco degli aggiornamenti.
        Some("release-sign") => {
            let key = take_opt(&mut args, "--key")?.context("--key <file della chiave dei rilasci>")?;
            let file = args.get(1).context("release-sign --key <chiave> <kripta.json>")?;
            let mut secret = std::fs::read_to_string(&key)?;
            let json = std::fs::read(file)?;
            let sig = kripta_core::update::sign(&json, &secret)?;
            let public = kripta_core::update::public_of(&secret)?;
            zeroize::Zeroize::zeroize(&mut secret);
            if public != kripta_core::update::RELEASE_PUBLIC_KEY {
                bail!("la chiave indicata non corrisponde alla chiave pubblica dei rilasci incorporata");
            }
            kripta_core::update::verify(&json, &sig)?;
            std::fs::write(format!("{file}.sig"), format!("{sig}\n"))?;
            println!("Firmato: {file}.sig");
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates() {
        assert_eq!(super::fmt_date(0), "1970-01-01 00:00 UTC");
        assert_eq!(super::fmt_date(1_764_150_000), "2025-11-26 09:40 UTC");
    }
}

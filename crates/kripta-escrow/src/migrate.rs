//! Migrazione del server su un'altra macchina (es. da un PC Windows a un Raspberry Pi).
//!
//! Il **nuovo** server, appena installato e ancora da configurare, si collega al vecchio:
//!
//! 1. legge l'impronta del certificato del vecchio server, che l'amministratore conferma
//!    (la stessa che compare nella console del vecchio server, scheda Server);
//! 2. accede con nome utente e password di un **amministratore** della console;
//! 3. il vecchio server **sospende le modifiche** (depositi, registrazioni, console: i client
//!    rimettono in coda e riprovano) e invia il pacchetto di migrazione: configurazione, chiave
//!    privata, chiave di firma, certificato TLS con la sua chiave, chiave SSH dei backup e
//!    l'intero archivio (nel formato dei backup, sigillato con la chiave pubblica del server);
//! 4. il nuovo server scrive tutto, ripristina l'archivio in SQLite e verifica ogni elemento
//!    (sigillo e conteggi dell'archivio, certificato e sua impronta, chiave privata);
//! 5. solo dopo la verifica conferma al vecchio server, che **cancella tutto**: archivio, chiavi,
//!    configurazione, backup nella cartella predefinita e servizio di sistema.
//!
//! Il certificato e le chiavi restano gli stessi: se l'indirizzo con cui i client raggiungono il
//! server non cambia (si sposta solo il port forwarding), le postazioni non si accorgono di nulla.
//! Se la conferma finale non arriva, il vecchio server riprende a funzionare da solo dopo
//! [`FREEZE_SECS`].

use crate::db::Db;
use crate::Config;
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const FORMAT: u32 = 1;
/// Durata massima della sospensione delle modifiche sul vecchio server in attesa della conferma.
pub const FREEZE_SECS: i64 = 30 * 60;

/// File trasferiti (nome standard nel nuovo server).
const PRIVATE_KEY: &str = "private.key";
const SIGNING_KEY: &str = "signing.key";
const TLS_CERT: &str = "tls-cert.pem";
const TLS_KEY: &str = "tls-key.pem";
const SSH_KEY: &str = "backup-ssh-key";
const SSH_PUB: &str = "backup-ssh-key.pub";
const KNOWN_HOSTS: &str = "backup-known-hosts";

/// Pacchetto di migrazione (viaggia solo nel canale TLS verificato con l'impronta).
#[derive(Serialize, Deserialize)]
pub struct Bundle {
    pub format: u32,
    pub created_unix: i64,
    pub source_version: String,
    pub organization: String,
    pub public_host: String,
    /// Impronta del certificato TLS trasferito.
    pub fingerprint: String,
    /// Testo di `kripta-escrow.toml` del vecchio server.
    pub config: String,
    /// Nome standard → contenuto (base64).
    pub files: BTreeMap<String, String>,
    /// Archivio completo nel formato dei backup (`.kbk`, base64).
    pub backup: String,
}

impl Drop for Bundle {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for v in self.files.values_mut() {
            v.zeroize();
        }
        self.config.zeroize();
    }
}

// ---------------------------------------------------------------- vecchio server

/// Prepara il pacchetto con tutto ciò che serve al nuovo server.
pub async fn build_bundle(cfg: &Config, db: &Db, public_key: &str, fingerprint: &str) -> Result<Bundle> {
    let mut files = BTreeMap::new();
    let mut add = |name: &str, p: &Path, required: bool| -> Result<()> {
        match std::fs::read(p) {
            Ok(b) => {
                files.insert(name.to_string(), B64.encode(b));
                Ok(())
            }
            Err(e) if required => Err(anyhow::anyhow!("lettura di {}: {e}", p.display())),
            Err(_) => Ok(()),
        }
    };
    add(PRIVATE_KEY, &cfg.private_key_file, true)?;
    if let Some(p) = &cfg.signing_key_file {
        add(SIGNING_KEY, p, true)?;
    }
    let (Some(cert), Some(key)) = (&cfg.tls_cert_file, &cfg.tls_key_file) else {
        bail!("questo server non usa il TLS integrato: la migrazione automatica non è disponibile");
    };
    add(TLS_CERT, cert, true)?;
    add(TLS_KEY, key, true)?;
    let ssh = &cfg.backup.sftp.key_file;
    add(SSH_KEY, ssh, false)?;
    add(SSH_PUB, &PathBuf::from(format!("{}.pub", ssh.display())), false)?;
    add(KNOWN_HOSTS, &cfg.dir().join(KNOWN_HOSTS), false)?;
    let config = std::fs::read_to_string(&cfg.path).with_context(|| format!("lettura di {}", cfg.path.display()))?;
    let (backup, _) = crate::backup::create(db, public_key, &cfg.organization).await?;
    Ok(Bundle {
        format: FORMAT,
        created_unix: crate::db::now(),
        source_version: env!("CARGO_PKG_VERSION").into(),
        organization: cfg.organization.clone(),
        public_host: cfg.public_host.clone(),
        fingerprint: fingerprint.to_string(),
        config,
        files,
        backup: B64.encode(backup),
    })
}

/// Cancella i dati del vecchio server dopo la conferma: svuota l'archivio (anche se è un database
/// esterno) e cancella subito le chiavi. Cartella, file informativo e servizio di sistema vengono
/// rimossi da [`post_exit_cleanup`], quando il server si è fermato e ha chiuso i file.
pub async fn wipe_source(cfg: &Config, db: &Db) {
    if let Err(e) = db.wipe_all().await {
        tracing::error!("svuotamento dell'archivio dopo la migrazione: {e:#}");
    }
    let mut keys = vec![cfg.private_key_file.clone()];
    keys.extend(cfg.signing_key_file.clone());
    keys.extend(cfg.tls_key_file.clone());
    keys.push(cfg.backup.sftp.key_file.clone());
    if let Some(st) = &cfg.storage {
        keys.extend(st.password_file.clone());
    }
    for k in keys {
        let _ = secure_delete(&k);
    }
    let dir = cfg.dir();
    let info = cfg.info_file.clone();
    *CLEANUP.lock().unwrap() = Some((dir, info));
}

static CLEANUP: Mutex<Option<(PathBuf, Option<PathBuf>)>> = Mutex::new(None);

/// Il server è stato migrato e va rimosso da questa macchina all'arresto?
pub fn cleanup_pending() -> bool {
    CLEANUP.lock().unwrap().is_some()
}

/// Dopo l'arresto del server migrato: cancella la cartella del server e il file informativo e
/// rimuove il servizio di sistema (su Linux e macOS il gestore dei servizi termina il processo).
pub fn post_exit_cleanup() {
    let Some((dir, info)) = CLEANUP.lock().unwrap().take() else { return };
    let _ = wipe_dir(&dir);
    if let Some(i) = info {
        let _ = std::fs::remove_file(i);
    }
    tracing::warn!("server migrato: cartella {} cancellata", dir.display());
    crate::service::remove_self();
}

/// Sovrascrive e cancella un file (i dati non restano leggibili nella cartella).
pub fn secure_delete(p: &Path) -> std::io::Result<()> {
    use std::io::Write;
    let len = std::fs::metadata(p)?.len();
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(p) {
        let zeros = vec![0u8; 64 * 1024];
        let mut left = len;
        while left > 0 {
            let n = left.min(zeros.len() as u64) as usize;
            if f.write_all(&zeros[..n]).is_err() {
                break;
            }
            left -= n as u64;
        }
        let _ = f.sync_all();
    }
    std::fs::remove_file(p)
}

/// Cancella una cartella con tutto il contenuto, sovrascrivendo i file.
pub fn wipe_dir(dir: &Path) -> std::io::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for e in std::fs::read_dir(dir)?.flatten() {
        let p = e.path();
        if p.is_dir() {
            let _ = wipe_dir(&p);
        } else {
            let _ = secure_delete(&p);
        }
    }
    std::fs::remove_dir_all(dir)
}

// ---------------------------------------------------------------- nuovo server

#[derive(Debug)]
struct Pin {
    expected: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _i: &[CertificateDer<'_>],
        _n: &ServerName<'_>,
        _o: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fp = kripta_core::identity::fingerprint_der(end_entity.as_ref());
        *self.seen.lock().unwrap() = Some(fp.clone());
        match &self.expected {
            Some(e) if *e != fp => Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.algs)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.algs)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn client(expected: Option<&str>, timeout: u64) -> Result<(reqwest::Client, Arc<Mutex<Option<String>>>)> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let seen = Arc::new(Mutex::new(None));
    let verifier = Arc::new(Pin { expected: expected.map(str::to_string), seen: seen.clone(), algs: provider.signature_verification_algorithms });
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let c = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .https_only(true)
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(timeout))
        .build()?;
    Ok((c, seen))
}

/// Indirizzo del vecchio server → URL di base (`https://host:porta`). Porta predefinita 443.
pub fn base_url(address: &str) -> Result<String> {
    let a = address.trim();
    let a = a.strip_prefix("https://").or_else(|| a.strip_prefix("HTTPS://")).unwrap_or(a).trim_end_matches('/');
    if a.is_empty() {
        bail!("indicare l'indirizzo del vecchio server (es. 192.168.1.10 oppure kripta.azienda.it:443)");
    }
    if a.contains("://") || a.contains('/') || a.contains(char::is_whitespace) {
        bail!("indirizzo non valido: indicare solo nome o IP del vecchio server ed eventualmente la porta");
    }
    // IPv6 senza parentesi e senza porta.
    if a.matches(':').count() > 1 && !a.starts_with('[') {
        let ip: std::net::Ipv6Addr = a.parse().context("indirizzo IPv6 non valido")?;
        return Ok(format!("https://[{ip}]:443"));
    }
    let port_of = |p: &str| p.parse::<u16>().ok().filter(|p| *p > 0).context("porta non valida");
    let (host, port) = if a.starts_with('[') {
        let i = a.find(']').context("indirizzo IPv6 non valido")?;
        match &a[i + 1..] {
            "" => (a[..=i].to_string(), 443),
            rest => (a[..=i].to_string(), port_of(rest.strip_prefix(':').context("indirizzo non valido")?)?),
        }
    } else {
        match a.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), port_of(p)?),
            None => (a.to_string(), 443),
        }
    };
    if host.is_empty() {
        bail!("indirizzo non valido");
    }
    Ok(format!("https://{host}:{port}"))
}

#[derive(Debug, Serialize)]
pub struct Probe {
    pub address: String,
    pub fingerprint: String,
    pub organization: String,
    pub server_version: String,
}

/// Primo contatto: impronta del certificato del vecchio server (da confermare) e sua versione.
pub async fn probe(address: &str) -> Result<Probe> {
    let base = base_url(address)?;
    let (c, seen) = client(None, 15)?;
    let r = c.get(format!("{base}/api/v1/hello")).send().await.map_err(|e| net_error(&base, e))?;
    let fingerprint = seen.lock().unwrap().clone().context("impronta del certificato non disponibile")?;
    let v: serde_json::Value = r.json().await.context("il server indicato non è un server Kripta")?;
    if v["status"] != "ok" {
        bail!("il server indicato non è un server Kripta");
    }
    Ok(Probe {
        address: base,
        fingerprint,
        organization: v["organization"].as_str().unwrap_or_default().to_string(),
        server_version: v["server_version"].as_str().unwrap_or_default().to_string(),
    })
}

fn net_error(base: &str, e: reqwest::Error) -> anyhow::Error {
    if e.is_connect() || e.is_timeout() {
        anyhow::anyhow!("impossibile raggiungere {base}: verificare indirizzo, porta e che il vecchio server sia acceso ({e})")
    } else {
        anyhow::anyhow!("comunicazione con {base} non riuscita: {e}")
    }
}

pub struct PullOptions {
    pub address: String,
    /// Impronta confermata dall'amministratore.
    pub fingerprint: String,
    pub username: String,
    pub password: String,
    /// Cartella del nuovo server (deve essere vuota o senza configurazione).
    pub dir: PathBuf,
    pub info_file: PathBuf,
}

#[derive(Debug, Serialize)]
pub struct PullSummary {
    pub config_path: PathBuf,
    pub organization: String,
    pub public_host: String,
    pub port: u16,
    pub fingerprint: String,
    pub signing_fingerprint: String,
    pub records: i64,
    pub tables: BTreeMap<String, i64>,
    /// Il vecchio server ha confermato la cancellazione.
    pub source_wiped: bool,
    pub warnings: Vec<String>,
}

struct Session {
    c: reqwest::Client,
    base: String,
    cookie: String,
}

impl Session {
    async fn post(&self, path: &str, body: serde_json::Value) -> Result<serde_json::Value> {
        let r = self
            .c
            .post(format!("{}{path}", self.base))
            .header("X-Kripta-Portal", "1")
            .header(reqwest::header::COOKIE, &self.cookie)
            .json(&body)
            .send()
            .await
            .map_err(|e| net_error(&self.base, e))?;
        let status = r.status();
        let v: serde_json::Value = r.json().await.unwrap_or_default();
        if status == reqwest::StatusCode::NOT_FOUND {
            bail!("il vecchio server non supporta la migrazione: aggiornarlo prima alla versione {} o successiva", env!("CARGO_PKG_VERSION"));
        }
        if !status.is_success() {
            bail!("{}", v["error"].as_str().unwrap_or(status.as_str()));
        }
        Ok(v)
    }
}

/// Importa il vecchio server in questa cartella. `progress` riceve i passaggi (testo).
pub async fn pull(o: &PullOptions, progress: &(dyn Fn(&str) + Send + Sync)) -> Result<PullSummary> {
    let expected = kripta_core::identity::normalize_fingerprint(&o.fingerprint).context("impronta del certificato non valida")?;
    let cfg_path = o.dir.join("kripta-escrow.toml");
    if cfg_path.exists() {
        bail!("questo server è già configurato ({}): la migrazione si fa solo su un server nuovo", cfg_path.display());
    }
    let base = base_url(&o.address)?;
    let (c, _) = client(Some(&expected), 600)?;

    progress("Accesso al vecchio server…");
    let r = c
        .post(format!("{base}/helpdesk/login"))
        .header("X-Kripta-Portal", "1")
        .json(&serde_json::json!({ "username": o.username, "password": o.password }))
        .send()
        .await
        .map_err(|e| net_error(&base, e))?;
    let status = r.status();
    let cookie = r
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| v.split(';').next().filter(|p| p.starts_with("kripta_session=")).map(str::to_string));
    let v: serde_json::Value = r.json().await.unwrap_or_default();
    if !status.is_success() {
        bail!("accesso non riuscito: {}", v["error"].as_str().unwrap_or(status.as_str()));
    }
    if v["role"] != "admin" {
        bail!("l'utente {} non è un amministratore del vecchio server", o.username);
    }
    let s = Session { c, base: base.clone(), cookie: cookie.context("sessione non ricevuta dal vecchio server")? };

    progress("Preparazione del pacchetto sul vecchio server (le modifiche lì sono sospese)…");
    let v = s.post("/helpdesk/api/migrate/export", serde_json::json!({ "password": o.password })).await?;
    let id = v["id"].as_str().unwrap_or_default().to_string();
    let sha = v["sha256"].as_str().unwrap_or_default().to_string();
    let text = v["bundle"].as_str().unwrap_or_default();
    if hex::encode(Sha256::digest(text.as_bytes())) != sha {
        let _ = s.post("/helpdesk/api/migrate/abort", serde_json::json!({ "id": id })).await;
        bail!("pacchetto di migrazione danneggiato durante il trasferimento: riprovare");
    }
    let bundle: Bundle = match serde_json::from_str(text) {
        Ok(b) => b,
        Err(e) => {
            let _ = s.post("/helpdesk/api/migrate/abort", serde_json::json!({ "id": id })).await;
            bail!("pacchetto di migrazione non valido: {e}");
        }
    };

    progress("Importazione e verifica…");
    let mut warnings = vec![];
    match install(o, &bundle, &expected, &cfg_path, &base, &mut warnings).await {
        Ok(mut summary) => {
            progress("Conferma al vecchio server: cancellazione dei dati…");
            match s.post("/helpdesk/api/migrate/finish", serde_json::json!({ "id": id, "sha256": sha })).await {
                Ok(_) => summary.source_wiped = true,
                Err(e) => summary.warnings.push(format!(
                    "Il vecchio server non ha confermato la cancellazione ({e}). I dati sono stati importati qui: spegnere il vecchio server e cancellarne la cartella a mano."
                )),
            }
            summary.warnings.splice(0..0, warnings);
            Ok(summary)
        }
        Err(e) => {
            // Nessuna traccia della migrazione non riuscita: il server resta da configurare.
            let _ = wipe_dir_contents(&o.dir);
            let _ = std::fs::remove_file(&o.info_file);
            let _ = s.post("/helpdesk/api/migrate/abort", serde_json::json!({ "id": id })).await;
            Err(e.context("migrazione annullata, il vecchio server riprende a funzionare"))
        }
    }
}

fn wipe_dir_contents(dir: &Path) -> std::io::Result<()> {
    for e in std::fs::read_dir(dir)?.flatten() {
        let p = e.path();
        if p.is_dir() {
            let _ = wipe_dir(&p);
        } else {
            let _ = secure_delete(&p);
        }
    }
    Ok(())
}

async fn install(o: &PullOptions, b: &Bundle, expected: &str, cfg_path: &Path, base: &str, warnings: &mut Vec<String>) -> Result<PullSummary> {
    if b.format != FORMAT {
        bail!("formato del pacchetto di migrazione non supportato ({})", b.format);
    }
    if b.fingerprint != expected {
        bail!("il certificato nel pacchetto non corrisponde a quello confermato");
    }
    crate::secure_dir(&o.dir)?;
    let file = |name: &str| -> Result<Option<Vec<u8>>> {
        b.files.get(name).map(|v| B64.decode(v).with_context(|| format!("{name} danneggiato"))).transpose()
    };
    for (name, public) in [(PRIVATE_KEY, false), (SIGNING_KEY, false), (TLS_CERT, true), (TLS_KEY, false), (SSH_KEY, false), (SSH_PUB, true), (KNOWN_HOSTS, true)] {
        if let Some(data) = file(name)? {
            let p = o.dir.join(name);
            if public {
                crate::write_public(&p, &data)?;
            } else {
                crate::write_private(&p, &data)?;
            }
        }
    }
    if !o.dir.join(PRIVATE_KEY).exists() || !o.dir.join(TLS_CERT).exists() || !o.dir.join(TLS_KEY).exists() {
        bail!("pacchetto incompleto: mancano le chiavi del server");
    }
    // Certificato e chiave TLS utilizzabili, con la stessa impronta confermata.
    crate::tls::acceptor(&o.dir.join(TLS_CERT), &o.dir.join(TLS_KEY)).context("certificato TLS trasferito non utilizzabile")?;
    if crate::tls::cert_fingerprint(&o.dir.join(TLS_CERT))? != expected {
        bail!("il certificato trasferito non corrisponde a quello confermato");
    }
    let text = rewrite_config(&b.config, base, &o.info_file, o.dir.join(SIGNING_KEY).exists(), warnings)?;
    crate::write_private(cfg_path, text.as_bytes())?;
    let cfg = crate::load_config(cfg_path)?;

    // Archivio: ripristino del backup (sigillo, hash e conteggi verificati) in SQLite.
    let sk = std::fs::read_to_string(&cfg.private_key_file)?.trim().to_string();
    let backup = B64.decode(&b.backup).context("archivio danneggiato")?;
    let storage = cfg.storage();
    let src = base.to_string();
    let m = {
        let db = Db::connect(storage).await?;
        let m = crate::backup::restore_into(&db, &backup, &sk).await?;
        db.audit("migrazione", "migration-imported", &src, &format!("{} record dal server {}", m.records, m.server_version), "").await?;
        m
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&cfg.database, std::fs::Permissions::from_mode(0o600));
    }
    let public_key = {
        let k = kripta_core::escrow::parse_secret_key(&sk)?;
        B64.encode(k.public_key().as_bytes())
    };
    let signing_fingerprint = match &cfg.signing_key_file {
        Some(p) => {
            let k = std::fs::read_to_string(p)?;
            let mut raw = B64.decode(k.trim()).context("chiave di firma danneggiata")?;
            let arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| anyhow::anyhow!("chiave di firma danneggiata"))?;
            use zeroize::Zeroize;
            raw.zeroize();
            let vk = ed25519_dalek::SigningKey::from_bytes(&arr).verifying_key();
            kripta_core::provision::fingerprint(&B64.encode(vk.to_bytes()))
        }
        None => String::new(),
    };
    let port = cfg.listen.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(443);
    let info = serde_json::json!({
        "organization": cfg.organization,
        "public_host": cfg.public_host,
        "listen": cfg.listen,
        "port": port,
        "legacy": [],
        "tls": true,
        "fingerprint": expected,
        "signing_fingerprint": signing_fingerprint,
        "public_key": public_key,
        "config_path": cfg_path,
        "storage": cfg.storage().describe(),
        "updated_unix": crate::db::now(),
    });
    if let Some(parent) = o.info_file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    crate::write_public(&o.info_file, &serde_json::to_vec_pretty(&info)?)?;
    Ok(PullSummary {
        config_path: cfg_path.to_path_buf(),
        organization: cfg.organization.clone(),
        public_host: cfg.public_host.clone(),
        port,
        fingerprint: expected.to_string(),
        signing_fingerprint,
        records: m.records,
        tables: m.tables,
        source_wiped: false,
        warnings: vec![],
    })
}

/// La cartella di backup del vecchio server è utilizzabile anche qui?
fn foreign_path(p: &str) -> bool {
    let p = p.trim();
    if p.is_empty() {
        return false;
    }
    let windows_like = p.contains('\\') || p.as_bytes().get(1) == Some(&b':');
    if cfg!(windows) {
        !windows_like && !p.starts_with('/')
    } else {
        windows_like || !Path::new(p).is_absolute() || !Path::new(p).exists()
    }
}

/// Configurazione del nuovo server: quella del vecchio, con i percorsi di questa macchina e
/// l'archivio SQLite integrato.
pub fn rewrite_config(old: &str, source: &str, info_file: &Path, has_signing: bool, warnings: &mut Vec<String>) -> Result<String> {
    let mut doc: toml_edit::DocumentMut = old.parse().context("configurazione del vecchio server non valida")?;
    if let Some(kind) = doc.get("storage").and_then(|s| s.get("kind")).and_then(|k| k.as_str()) {
        if kind != "sqlite" {
            warnings.push(format!(
                "L'archivio del vecchio server era un database {kind}: qui le chiavi sono nell'archivio SQLite integrato. Il database {kind} è stato svuotato."
            ));
        }
    }
    doc.remove("storage");
    doc.remove("legacy_listen");
    doc["database"] = toml_edit::value("kripta-escrow.db");
    doc["private_key_file"] = toml_edit::value(PRIVATE_KEY);
    if has_signing {
        doc["signing_key_file"] = toml_edit::value(SIGNING_KEY);
    } else {
        doc.remove("signing_key_file");
    }
    doc["tls_cert_file"] = toml_edit::value(TLS_CERT);
    doc["tls_key_file"] = toml_edit::value(TLS_KEY);
    doc["info_file"] = toml_edit::value(info_file.display().to_string());
    if let Some(bk) = doc.get_mut("backup").and_then(|b| b.as_table_like_mut()) {
        let folder = bk.get("folder").and_then(|f| f.as_str()).unwrap_or("").to_string();
        if foreign_path(&folder) {
            bk.remove("folder");
            warnings.push(format!(
                "La cartella dei backup del vecchio server ({folder}) non esiste su questa macchina: i backup vanno nella cartella predefinita. Configurare una destinazione esterna dalla console (Backup)."
            ));
        }
        if let Some(sftp) = bk.get_mut("sftp").and_then(|s| s.as_table_like_mut()) {
            sftp.remove("key_file");
        }
    }
    let mut text = format!(
        "# Kripta Server — migrato da {source} il {}\n",
        crate::fmt_date(crate::db::now())
    );
    text.push_str(&doc.to_string());
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// Migrazione completa tra due server reali (vecchio server in esecuzione, nuovo da configurare).
    #[test]
    fn end_to_end_migration() {
        let base = std::env::temp_dir().join(format!("kripta-mig-{}", uuid::Uuid::new_v4().simple()));
        let (src, dst) = (base.join("old"), base.join("new"));
        std::fs::create_dir_all(&dst).unwrap();
        let port = free_port();
        let s = crate::init(&crate::InitOptions {
            dir: src.clone(),
            info_file: src.join("server-info.json"),
            hosts: vec!["kripta.acme.test".into()],
            port,
            organization: "ACME".into(),
            admin_user: "admin".into(),
            admin_password: "password-molto-lunga".into(),
            storage: None,
        })
        .unwrap();
        let cfg = crate::load_config(&s.config_path).unwrap();
        let src_key = std::fs::read_to_string(&cfg.private_key_file).unwrap();
        let st = cfg.storage();
        crate::block_on(async move {
            let db = Db::connect(st).await?;
            db.create_token("Amministrazione", &"ab".repeat(32), "admin", 0, 5).await?;
            db.create_token("Magazzino", &"cd".repeat(32), "admin", 0, 5).await?;
            Ok(())
        })
        .unwrap();

        // Vecchio server in esecuzione.
        let c2 = cfg.clone();
        let server = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
            rt.block_on(crate::web::serve(c2, std::future::pending::<()>())).unwrap();
        });
        for _ in 0..100 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let addr = format!("127.0.0.1:{port}");
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let p = rt.block_on(probe(&addr)).unwrap();
        assert_eq!(p.fingerprint, s.fingerprint);
        assert_eq!(p.organization, "ACME");

        let opts = |pw: &str| PullOptions {
            address: addr.clone(),
            fingerprint: p.fingerprint.clone(),
            username: "admin".into(),
            password: pw.into(),
            dir: dst.clone(),
            info_file: dst.join("server-info.json"),
        };
        // Password sbagliata: nulla cambia, né qui né sul vecchio server.
        assert!(rt.block_on(pull(&opts("sbagliata-sbagliata"), &|_| {})).is_err());
        assert!(!dst.join("kripta-escrow.toml").exists());
        // Impronta diversa: rifiutata prima di inviare le credenziali.
        let mut wrong = opts("password-molto-lunga");
        wrong.fingerprint = "00".repeat(32);
        assert!(rt.block_on(pull(&wrong, &|_| {})).is_err());

        let sum = rt.block_on(pull(&opts("password-molto-lunga"), &|_| {})).unwrap();
        assert!(sum.source_wiped, "{:?}", sum.warnings);
        assert_eq!(sum.organization, "ACME");
        assert_eq!(sum.public_host, "kripta.acme.test");
        assert_eq!(sum.port, port);
        assert_eq!(sum.fingerprint, s.fingerprint);
        assert_eq!(sum.signing_fingerprint, s.signing_fingerprint);
        assert_eq!(sum.tables.get("tokens"), Some(&2));
        assert_eq!(sum.tables.get("users"), Some(&1));

        // Nuovo server: stesse chiavi, archivio completo, configurazione valida.
        let ncfg = crate::load_config(&sum.config_path).unwrap();
        assert_eq!(std::fs::read_to_string(&ncfg.private_key_file).unwrap(), src_key);
        assert_eq!(crate::tls::cert_fingerprint(ncfg.tls_cert_file.as_ref().unwrap()).unwrap(), s.fingerprint);
        let nst = ncfg.storage();
        let counts = crate::block_on(async move { Db::connect(nst).await?.counts().await }).unwrap();
        assert!(counts.iter().any(|(t, n)| t == "tokens" && *n == 2));

        // Vecchio server: si ferma, chiavi cancellate, archivio vuoto, cartella da rimuovere all'uscita.
        server.join().unwrap();
        assert!(!cfg.private_key_file.exists());
        assert!(!cfg.tls_key_file.as_ref().unwrap().exists());
        let ost = cfg.storage();
        let left = crate::block_on(async move { Db::connect(ost).await?.counts().await }).unwrap();
        assert!(left.iter().all(|(_, n)| *n == 0), "{left:?}");
        assert!(cleanup_pending());
        *CLEANUP.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn base_urls() {
        assert_eq!(base_url("192.168.1.10").unwrap(), "https://192.168.1.10:443");
        assert_eq!(base_url("https://kripta.azienda.it/").unwrap(), "https://kripta.azienda.it:443");
        assert_eq!(base_url("kripta.azienda.it:8443").unwrap(), "https://kripta.azienda.it:8443");
        assert_eq!(base_url("[2001:db8::1]:443").unwrap(), "https://[2001:db8::1]:443");
        assert_eq!(base_url("2001:db8::1").unwrap(), "https://[2001:db8::1]:443");
        assert!(base_url("").is_err());
        assert!(base_url("http://x/y").is_err());
        assert!(base_url("host:abc").is_err());
    }

    #[test]
    fn config_rewritten_for_new_machine() {
        let old = "organization = \"ACME\"\npublic_host = \"kripta.acme.it\"\nlisten = \"0.0.0.0:443\"\n\
                   database = \"kripta-escrow.db\"\nprivate_key_file = 'C:\\ProgramData\\Kripta\\Server\\private.key'\n\
                   signing_key_file = \"signing.key\"\ntls_cert_file = \"tls-cert.pem\"\ntls_key_file = \"tls-key.pem\"\n\
                   info_file = 'C:\\ProgramData\\Kripta\\server-info.json'\n\
                   [[legacy_listen]]\nlisten = \"0.0.0.0:8443\"\nuntil_unix = 1\n\
                   [storage]\nkind = \"sqlserver\"\nhost = \"db\"\n\
                   [backup]\nenabled = true\nfolder = '\\\\nas\\backup\\kripta'\n[backup.sftp]\nkey_file = 'C:\\k'\n\
                   [policy]\nblock_autorun = true\n";
        let mut w = vec![];
        let t = rewrite_config(old, "https://192.168.1.10:443", Path::new("/etc/kripta/server-info.json"), true, &mut w).unwrap();
        let v: toml::Value = toml::from_str(&t).unwrap();
        assert_eq!(v["organization"].as_str(), Some("ACME"));
        assert_eq!(v["listen"].as_str(), Some("0.0.0.0:443"));
        assert_eq!(v["private_key_file"].as_str(), Some("private.key"));
        assert_eq!(v["info_file"].as_str(), Some("/etc/kripta/server-info.json"));
        assert!(v.get("storage").is_none());
        assert!(v.get("legacy_listen").is_none());
        assert_eq!(v["policy"]["block_autorun"].as_bool(), Some(true));
        if !cfg!(windows) {
            assert!(v["backup"].get("folder").is_none());
            assert_eq!(w.len(), 2);
        }
        assert!(v["backup"]["sftp"].get("key_file").is_none());
    }
}

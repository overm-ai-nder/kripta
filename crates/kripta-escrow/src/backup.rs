//! Backup dell'archivio delle chiavi.
//!
//! **Formato** (`kripta-backup-AAAAMMGG-hhmmss.kbk`): esportazione logica di tutte le tabelle
//! (operatori, token, postazioni, chiavi sigillate, audit), compressa e **sigillata con la chiave
//! pubblica del server**. Il server non deve conoscere altri segreti per fare un backup; per leggerlo
//! serve `private.key` (vedi [`crate::custody`]). Il formato non dipende dal motore: un backup di SQLite
//! si ripristina anche su PostgreSQL o SQL Server (ed è così che si migra).
//!
//! ```text
//! KRIPTA-BACKUP-1\n
//! {"created_unix":…,"records":…,"tables":{…},"sha256":"…",…}\n   ← intestazione in chiaro (nessun segreto)
//! <crypto_box sealed box di gzip(JSON)>
//! ```
//!
//! **Ciclo:** esportazione → sigillatura → verifica completa (apertura, hash, conteggi) → copia sulla
//! destinazione → verifica della copia → rotazione (7 giornalieri, 4 settimanali, 12 mensili) →
//! registro in `backup_runs` → email in caso di errore (e, se richiesto, anche di successo).
//!
//! **Destinazioni:** cartella (disco locale, disco esterno o cartella di rete montata / percorso UNC),
//! archivio S3 compatibile (AWS, MinIO, Wasabi…, firma SigV4), server SFTP (client `sftp` di sistema,
//! presente su Windows 10+, macOS e Linux; chiave SSH dedicata e host verificato).

use crate::db::{Db, Row};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const MAGIC: &[u8] = b"KRIPTA-BACKUP-1\n";
pub const EXT: &str = "kbk";

// ---------------------------------------------------------------- configurazione

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Dest {
    #[default]
    Folder,
    S3,
    Sftp,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct S3Config {
    /// Es. `https://s3.eu-south-1.amazonaws.com` o `https://minio.azienda.local:9000`.
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub bucket: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub access_key: String,
    #[serde(default)]
    pub secret_key: String,
    /// `https://endpoint/bucket/oggetto` invece di `https://bucket.endpoint/oggetto` (MinIO, NAS).
    #[serde(default)]
    pub path_style: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SftpConfig {
    #[serde(default)]
    pub host: String,
    #[serde(default = "ssh_port")]
    pub port: u16,
    #[serde(default)]
    pub user: String,
    /// Cartella remota.
    #[serde(default)]
    pub path: String,
    /// Chiave privata SSH dedicata (generabile dalla console). Vuoto = `backup-ssh-key` nella cartella del server.
    #[serde(default)]
    pub key_file: PathBuf,
}
fn ssh_port() -> u16 {
    22
}
impl Default for SftpConfig {
    fn default() -> Self {
        SftpConfig { host: String::new(), port: 22, user: String::new(), path: String::new(), key_file: PathBuf::new() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Ora locale del backup giornaliero (HH:MM).
    #[serde(default = "default_time")]
    pub time: String,
    #[serde(default)]
    pub destination: Dest,
    /// Cartella di destinazione. Vuoto = `backups` nella cartella del server (stesso disco: sconsigliato).
    #[serde(default)]
    pub folder: PathBuf,
    #[serde(default = "seven")]
    pub keep_daily: u32,
    #[serde(default = "four")]
    pub keep_weekly: u32,
    #[serde(default = "twelve")]
    pub keep_monthly: u32,
    #[serde(default)]
    pub s3: S3Config,
    #[serde(default)]
    pub sftp: SftpConfig,
    /// Cartella del server (impostata al caricamento).
    #[serde(skip)]
    pub server_dir: PathBuf,
}
fn yes() -> bool {
    true
}
fn default_time() -> String {
    "02:00".into()
}
fn seven() -> u32 {
    7
}
fn four() -> u32 {
    4
}
fn twelve() -> u32 {
    12
}
impl Default for BackupConfig {
    fn default() -> Self {
        BackupConfig {
            enabled: true,
            time: default_time(),
            destination: Dest::Folder,
            folder: PathBuf::new(),
            keep_daily: 7,
            keep_weekly: 4,
            keep_monthly: 12,
            s3: S3Config::default(),
            sftp: SftpConfig::default(),
            server_dir: PathBuf::new(),
        }
    }
}

impl BackupConfig {
    pub fn resolve(&mut self, base: &Path) {
        self.server_dir = base.to_path_buf();
        if self.folder.as_os_str().is_empty() {
            self.folder = base.join("backups");
        } else if self.folder.is_relative() {
            self.folder = base.join(&self.folder);
        }
        if self.sftp.key_file.as_os_str().is_empty() {
            self.sftp.key_file = base.join("backup-ssh-key");
        } else if self.sftp.key_file.is_relative() {
            self.sftp.key_file = base.join(&self.sftp.key_file);
        }
    }

    /// Descrizione della destinazione (senza segreti).
    pub fn describe(&self) -> String {
        match self.destination {
            Dest::Folder => format!("cartella {}", self.folder.display()),
            Dest::S3 => format!("S3 {}/{}{}", self.s3.endpoint.trim_end_matches('/'), self.s3.bucket, if self.s3.prefix.is_empty() { String::new() } else { format!("/{}", self.s3.prefix.trim_matches('/')) }),
            Dest::Sftp => format!("SFTP {}@{}:{}{}", self.sftp.user, self.sftp.host, self.sftp.port, self.sftp.path),
        }
    }

    /// La destinazione è sullo stesso disco del server (protegge dagli errori, non dai guasti del disco).
    pub fn same_disk(&self) -> bool {
        self.destination == Dest::Folder && self.folder.starts_with(&self.server_dir)
    }

    /// Orario (ora, minuti) valido.
    pub fn hhmm(&self) -> Result<(u32, u32)> {
        let (h, m) = self.time.split_once(':').context("orario non valido (HH:MM)")?;
        let (h, m): (u32, u32) = (h.trim().parse()?, m.trim().parse()?);
        if h > 23 || m > 59 {
            bail!("orario non valido (HH:MM)");
        }
        Ok((h, m))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default = "smtp_port")]
    pub smtp_port: u16,
    /// `starttls` (porta 587), `tls` (porta 465) o `none` (solo relay interni).
    #[serde(default = "starttls")]
    pub security: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub to: Vec<String>,
    /// Email anche quando il backup riesce (altrimenti solo in caso di errore).
    #[serde(default)]
    pub notify_success: bool,
}
fn smtp_port() -> u16 {
    587
}
fn starttls() -> String {
    "starttls".into()
}
impl Default for AlertConfig {
    fn default() -> Self {
        AlertConfig {
            enabled: false,
            smtp_host: String::new(),
            smtp_port: 587,
            security: starttls(),
            user: String::new(),
            password: String::new(),
            from: String::new(),
            to: vec![],
            notify_success: false,
        }
    }
}

// ---------------------------------------------------------------- formato

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub created_unix: i64,
    pub created: String,
    pub server_version: String,
    pub organization: String,
    pub storage: String,
    /// Impronta breve della chiave pubblica con cui il backup è sigillato.
    pub key_id: String,
    pub records: i64,
    pub tables: BTreeMap<String, i64>,
    /// SHA-256 del contenuto compresso (prima della sigillatura).
    pub sha256: String,
}

#[derive(Serialize, Deserialize)]
struct Payload {
    tables: Vec<(String, Vec<Row>)>,
}

pub fn file_name(unix: i64) -> String {
    let d = crate::fmt_date(unix); // "AAAA-MM-GG hh:mm UTC"
    let digits: String = d.chars().filter(|c| c.is_ascii_digit()).collect();
    format!("kripta-backup-{}-{}{:02}.{EXT}", &digits[..8], &digits[8..12], unix.rem_euclid(60))
}

/// Data (unix) dal nome del file, se è un backup di Kripta.
pub fn parse_name(name: &str) -> Option<i64> {
    let s = name.strip_prefix("kripta-backup-")?.strip_suffix(&format!(".{EXT}"))?;
    let (d, t) = s.split_once('-')?;
    if d.len() != 8 || t.len() != 6 {
        return None;
    }
    let n = |a: &str| a.parse::<i64>().ok();
    let (y, mo, da) = (n(&d[..4])?, n(&d[4..6])?, n(&d[6..8])?);
    let (h, mi, se) = (n(&t[..2])?, n(&t[2..4])?, n(&t[4..6])?);
    // giorni dall'epoca (algoritmo days_from_civil)
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + da - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + se)
}

/// Crea il backup: (byte del file, manifest).
pub async fn create(db: &Db, public_key_b64: &str, organization: &str) -> Result<(Vec<u8>, Manifest)> {
    let tables = db.export_all().await.context("esportazione dell'archivio")?;
    let counts: BTreeMap<String, i64> = tables.iter().map(|(t, r)| (t.clone(), r.len() as i64)).collect();
    let records = counts.values().sum();
    let json = serde_json::to_vec(&Payload { tables })?;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&json)?;
    let compressed = gz.finish()?;
    let pk = kripta_core::escrow::parse_public_key(public_key_b64)?;
    let sealed = pk.seal(&mut rand::rngs::OsRng, &compressed).map_err(|_| anyhow::anyhow!("sigillatura del backup"))?;
    let now = crate::db::now();
    let m = Manifest {
        format: 1,
        created_unix: now,
        created: crate::fmt_date(now),
        server_version: env!("CARGO_PKG_VERSION").into(),
        organization: organization.into(),
        storage: db.cfg.describe(),
        key_id: kripta_core::shamir::key_id(pk.as_bytes()),
        records,
        tables: counts,
        sha256: hex::encode(Sha256::digest(&compressed)),
    };
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&serde_json::to_vec(&m)?);
    out.push(b'\n');
    out.extend_from_slice(&sealed);
    Ok((out, m))
}

/// Legge solo l'intestazione (senza chiave privata).
pub fn read_manifest(data: &[u8]) -> Result<(Manifest, usize)> {
    let rest = data.strip_prefix(MAGIC).context("non è un backup di Kripta")?;
    let nl = rest.iter().position(|&b| b == b'\n').context("intestazione del backup danneggiata")?;
    let m: Manifest = serde_json::from_slice(&rest[..nl]).context("intestazione del backup danneggiata")?;
    Ok((m, MAGIC.len() + nl + 1))
}

/// Apre e verifica completamente un backup (serve la chiave privata del server).
pub fn open(data: &[u8], private_key_b64: &str) -> Result<(Manifest, Vec<(String, Vec<Row>)>)> {
    let (m, off) = read_manifest(data)?;
    let sk = kripta_core::escrow::parse_secret_key(private_key_b64)?;
    if kripta_core::shamir::key_id(sk.public_key().as_bytes()) != m.key_id {
        bail!("il backup è sigillato con un'altra chiave del server (impronta {})", m.key_id);
    }
    let compressed = sk.unseal(&data[off..]).map_err(|_| anyhow::anyhow!("backup danneggiato o alterato (sigillo non valido)"))?;
    if hex::encode(Sha256::digest(&compressed)) != m.sha256 {
        bail!("backup danneggiato (hash diverso)");
    }
    let mut json = Vec::new();
    flate2::read::GzDecoder::new(&compressed[..]).read_to_end(&mut json)?;
    let p: Payload = serde_json::from_slice(&json).context("contenuto del backup non valido")?;
    for (t, rows) in &p.tables {
        if m.tables.get(t).copied().unwrap_or(-1) != rows.len() as i64 {
            bail!("backup incoerente: conteggio della tabella {t}");
        }
    }
    Ok((m, p.tables))
}

// ---------------------------------------------------------------- rotazione

/// Backup da conservare (giornalieri, settimanali, mensili): restituisce i nomi da eliminare.
pub fn prune_plan(names: &[String], keep_daily: u32, keep_weekly: u32, keep_monthly: u32) -> Vec<String> {
    let mut dated: Vec<(i64, &String)> = names.iter().filter_map(|n| parse_name(n).map(|t| (t, n))).collect();
    dated.sort_by(|a, b| b.0.cmp(&a.0)); // dal più recente
    let mut keep = std::collections::HashSet::new();
    let mut pick = |period: &dyn Fn(i64) -> i64, limit: u32| {
        let mut seen = std::collections::HashSet::new();
        for (t, n) in &dated {
            if seen.len() as u32 >= limit {
                break;
            }
            if seen.insert(period(*t)) {
                keep.insert((*n).clone());
            }
        }
    };
    let day = |t: i64| t.div_euclid(86_400);
    let week = |t: i64| (t.div_euclid(86_400) + 3).div_euclid(7); // settimane da lunedì
    let month = |t: i64| {
        let d = crate::fmt_date(t);
        d[..4].parse::<i64>().unwrap_or(0) * 12 + d[5..7].parse::<i64>().unwrap_or(0)
    };
    pick(&day, keep_daily.max(1));
    pick(&week, keep_weekly);
    pick(&month, keep_monthly);
    dated.iter().filter(|(_, n)| !keep.contains(*n)).map(|(_, n)| (*n).clone()).collect()
}

// ---------------------------------------------------------------- destinazioni

pub async fn put(cfg: &BackupConfig, name: &str, data: &[u8]) -> Result<()> {
    match cfg.destination {
        Dest::Folder => {
            std::fs::create_dir_all(&cfg.folder).with_context(|| format!("cartella {}", cfg.folder.display()))?;
            let tmp = cfg.folder.join(format!(".{name}.tmp"));
            std::fs::write(&tmp, data).with_context(|| format!("scrittura in {}", cfg.folder.display()))?;
            std::fs::rename(&tmp, cfg.folder.join(name))?;
            // Verifica della copia.
            let back = std::fs::read(cfg.folder.join(name))?;
            if Sha256::digest(&back) != Sha256::digest(data) {
                bail!("la copia nella cartella di destinazione non corrisponde");
            }
            Ok(())
        }
        Dest::S3 => {
            s3::put(&cfg.s3, name, data).await?;
            let size = s3::head(&cfg.s3, name).await?;
            if size != data.len() as u64 {
                bail!("la copia su S3 non corrisponde (dimensione {size})");
            }
            Ok(())
        }
        Dest::Sftp => {
            let c = cfg.clone();
            let (name, data) = (name.to_string(), data.to_vec());
            tokio::task::spawn_blocking(move || sftp::put(&c, &name, &data)).await?
        }
    }
}

pub async fn list(cfg: &BackupConfig) -> Result<Vec<String>> {
    let mut v = match cfg.destination {
        Dest::Folder => match std::fs::read_dir(&cfg.folder) {
            Ok(rd) => rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(e) => return Err(e).with_context(|| format!("cartella {}", cfg.folder.display())),
        },
        Dest::S3 => s3::list(&cfg.s3).await?,
        Dest::Sftp => {
            let c = cfg.clone();
            tokio::task::spawn_blocking(move || sftp::list(&c)).await??
        }
    };
    v.retain(|n| parse_name(n).is_some());
    v.sort();
    Ok(v)
}

pub async fn delete(cfg: &BackupConfig, name: &str) -> Result<()> {
    match cfg.destination {
        Dest::Folder => Ok(std::fs::remove_file(cfg.folder.join(name))?),
        Dest::S3 => s3::delete(&cfg.s3, name).await,
        Dest::Sftp => {
            let c = cfg.clone();
            let n = name.to_string();
            tokio::task::spawn_blocking(move || sftp::delete(&c, &n)).await?
        }
    }
}

/// Prova della destinazione: scrive, elenca ed elimina un piccolo file.
pub async fn test_destination(cfg: &BackupConfig) -> Result<String> {
    let name = file_name(crate::db::now()).replace("kripta-backup-", "kripta-backup-test-");
    let probe = b"Kripta: prova di scrittura della destinazione dei backup\n";
    // Il file di prova non rispetta il formato dei nomi: si usa put/delete diretti.
    put(cfg, &name, probe).await?;
    let existing = list(cfg).await.map(|v| v.len()).unwrap_or(0);
    delete(cfg, &name).await?;
    Ok(format!("{}: scrittura, verifica e cancellazione riuscite ({existing} backup presenti)", cfg.describe()))
}

mod s3 {
    //! Client S3 minimale (PUT, HEAD, LIST, DELETE) con firma AWS Signature V4.
    use super::S3Config;
    use anyhow::{bail, Context, Result};
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};

    fn hmac(key: &[u8], data: &str) -> Vec<u8> {
        let mut m = Hmac::<Sha256>::new_from_slice(key).expect("hmac");
        m.update(data.as_bytes());
        m.finalize().into_bytes().to_vec()
    }

    fn enc(s: &str, keep_slash: bool) -> String {
        let mut out = String::new();
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
                b'/' if keep_slash => out.push('/'),
                _ => out.push_str(&format!("%{b:02X}")),
            }
        }
        out
    }

    fn key(c: &S3Config, name: &str) -> String {
        let p = c.prefix.trim_matches('/');
        if p.is_empty() {
            name.to_string()
        } else {
            format!("{p}/{name}")
        }
    }

    /// (url, host, path canonico)
    fn target(c: &S3Config, object: &str) -> Result<(String, String, String)> {
        let ep = c.endpoint.trim_end_matches('/');
        let (scheme, host) = ep.split_once("://").context("endpoint S3 non valido (https://…)")?;
        if c.bucket.is_empty() {
            bail!("bucket S3 non indicato");
        }
        let obj = enc(object, true);
        Ok(if c.path_style {
            let path = format!("/{}/{obj}", enc(&c.bucket, false));
            (format!("{scheme}://{host}{path}"), host.to_string(), path)
        } else {
            let h = format!("{}.{host}", c.bucket);
            let path = format!("/{obj}");
            (format!("{scheme}://{h}{path}"), h, path)
        })
    }

    async fn send(c: &S3Config, method: &str, object: &str, query: &[(&str, String)], body: Vec<u8>) -> Result<reqwest::Response> {
        let (url, host, path) = target(c, object)?;
        let now = chrono::Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date = now.format("%Y%m%d").to_string();
        let region = if c.region.is_empty() { "us-east-1" } else { c.region.as_str() };
        let payload_hash = hex::encode(Sha256::digest(&body));
        let mut q: Vec<(String, String)> = query.iter().map(|(k, v)| (enc(k, false), enc(v, false))).collect();
        q.sort();
        let canonical_query = q.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");
        let canonical_headers = format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical = format!("{method}\n{path}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
        let scope = format!("{date}/{region}/s3/aws4_request");
        let to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", hex::encode(Sha256::digest(canonical.as_bytes())));
        let k = hmac(&hmac(&hmac(&hmac(format!("AWS4{}", c.secret_key).as_bytes(), &date), region), "s3"), "aws4_request");
        let sig = hex::encode(hmac(&k, &to_sign));
        let auth = format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}", c.access_key);
        let full = if canonical_query.is_empty() { url } else { format!("{url}?{canonical_query}") };
        let client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(300)).build()?;
        let r = client
            .request(method.parse()?, full)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", payload_hash)
            .header("authorization", auth)
            .body(body)
            .send()
            .await
            .context("connessione a S3")?;
        Ok(r)
    }

    async fn check(r: reqwest::Response, what: &str) -> Result<reqwest::Response> {
        if r.status().is_success() {
            return Ok(r);
        }
        let status = r.status();
        let body = r.text().await.unwrap_or_default();
        let code = roxmltree::Document::parse(&body)
            .ok()
            .and_then(|d| d.descendants().find(|n| n.has_tag_name("Code")).and_then(|n| n.text().map(str::to_string)))
            .unwrap_or_default();
        bail!("S3 {what}: HTTP {status} {code}")
    }

    pub async fn put(c: &S3Config, name: &str, data: &[u8]) -> Result<()> {
        check(send(c, "PUT", &key(c, name), &[], data.to_vec()).await?, "caricamento").await?;
        Ok(())
    }

    pub async fn head(c: &S3Config, name: &str) -> Result<u64> {
        let r = check(send(c, "HEAD", &key(c, name), &[], vec![]).await?, "verifica").await?;
        Ok(r.headers().get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()).unwrap_or(0))
    }

    pub async fn delete(c: &S3Config, name: &str) -> Result<()> {
        check(send(c, "DELETE", &key(c, name), &[], vec![]).await?, "eliminazione").await?;
        Ok(())
    }

    pub async fn list(c: &S3Config) -> Result<Vec<String>> {
        let prefix = {
            let p = c.prefix.trim_matches('/');
            if p.is_empty() { String::new() } else { format!("{p}/") }
        };
        let mut out = vec![];
        let mut token: Option<String> = None;
        loop {
            let mut q = vec![("list-type", "2".to_string()), ("prefix", prefix.clone())];
            if let Some(t) = &token {
                q.push(("continuation-token", t.clone()));
            }
            let r = check(send(c, "GET", "", &q, vec![]).await?, "elenco").await?;
            let body = r.text().await?;
            let doc = roxmltree::Document::parse(&body).context("risposta S3 non valida")?;
            for k in doc.descendants().filter(|n| n.has_tag_name("Key")) {
                if let Some(t) = k.text() {
                    out.push(t.strip_prefix(&prefix).unwrap_or(t).to_string());
                }
            }
            let truncated = doc.descendants().any(|n| n.has_tag_name("IsTruncated") && n.text() == Some("true"));
            token = doc.descendants().find(|n| n.has_tag_name("NextContinuationToken")).and_then(|n| n.text().map(str::to_string));
            if !truncated || token.is_none() {
                break;
            }
        }
        Ok(out)
    }
}

pub mod sftp {
    //! SFTP tramite il client OpenSSH di sistema in modalità batch (nessuna password: chiave dedicata).
    use super::BackupConfig;
    use anyhow::{bail, Context, Result};
    use std::process::Command;

    fn sftp_cmd() -> &'static str {
        if cfg!(windows) {
            "sftp.exe"
        } else {
            "sftp"
        }
    }

    fn remote_dir(c: &BackupConfig) -> String {
        let p = c.sftp.path.trim_end_matches('/');
        if p.is_empty() {
            ".".into()
        } else {
            p.to_string()
        }
    }

    fn quote(s: &str) -> String {
        format!("\"{}\"", s.replace('"', "\\\""))
    }

    /// Cartella temporanea accessibile solo all'utente del server.
    fn private_temp_dir(prefix: &str) -> Result<std::path::PathBuf> {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", uuid::Uuid::new_v4().simple()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&dir)?;
        Ok(dir)
    }

    /// Esegue i comandi sftp; restituisce l'output standard.
    fn run(c: &BackupConfig, commands: &str) -> Result<String> {
        if c.sftp.host.is_empty() || c.sftp.user.is_empty() {
            bail!("server SFTP non configurato");
        }
        if !c.sftp.key_file.exists() {
            bail!("chiave SSH {} non trovata: generarla dalla console (Backup › Genera chiave SSH)", c.sftp.key_file.display());
        }
        let dir = private_temp_dir("kripta-sftp")?;
        let batch = dir.join("batch");
        std::fs::write(&batch, commands)?;
        let known = c.server_dir.join("backup-known-hosts");
        let mut cmd = Command::new(sftp_cmd());
        cmd.arg("-b")
            .arg(&batch)
            .arg("-P")
            .arg(c.sftp.port.to_string())
            .arg("-i")
            .arg(&c.sftp.key_file)
            .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=20", "-o", "StrictHostKeyChecking=accept-new", "-o", "IdentitiesOnly=yes"])
            .arg("-o")
            .arg(format!("UserKnownHostsFile={}", known.display()))
            .arg(format!("{}@{}", c.sftp.user, c.sftp.host));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let out = cmd.output().context("client sftp non disponibile")?;
        let _ = std::fs::remove_dir_all(&dir);
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let line = err.lines().filter(|l| !l.trim().is_empty()).last().unwrap_or("errore sconosciuto");
            bail!("SFTP: {line}");
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn put(c: &BackupConfig, name: &str, data: &[u8]) -> Result<()> {
        let dir = private_temp_dir("kripta-up")?;
        let local = dir.join(name);
        std::fs::write(&local, data)?;
        let rd = remote_dir(c);
        let tmp = format!("{rd}/.{name}.tmp");
        let r = run(
            c,
            &format!(
                "-mkdir {}\nput {} {}\nrename {} {}\nls -l {}\n",
                quote(&rd),
                quote(&local.display().to_string().replace('\\', "/")),
                quote(&tmp),
                quote(&tmp),
                quote(&format!("{rd}/{name}")),
                quote(&format!("{rd}/{name}"))
            ),
        );
        let _ = std::fs::remove_dir_all(&dir);
        let out = r?;
        // Verifica della copia: la dimensione remota deve coincidere.
        let size_ok = out.lines().any(|l| l.contains(name) && l.split_whitespace().any(|w| w == data.len().to_string()));
        if !size_ok {
            bail!("la copia sul server SFTP non corrisponde");
        }
        Ok(())
    }

    pub fn list(c: &BackupConfig) -> Result<Vec<String>> {
        let out = run(c, &format!("ls -1 {}\n", quote(&remote_dir(c))))?;
        Ok(out
            .lines()
            .filter(|l| !l.starts_with("sftp>"))
            .map(|l| l.trim().rsplit('/').next().unwrap_or("").to_string())
            .filter(|l| !l.is_empty())
            .collect())
    }

    pub fn delete(c: &BackupConfig, name: &str) -> Result<()> {
        run(c, &format!("rm {}\n", quote(&format!("{}/{name}", remote_dir(c)))))?;
        Ok(())
    }

    /// Genera la chiave SSH dedicata ai backup; restituisce la chiave pubblica da autorizzare sul server SFTP.
    pub fn keygen(c: &BackupConfig, comment: &str) -> Result<String> {
        let k = &c.sftp.key_file;
        if !k.exists() {
            let mut cmd = Command::new(if cfg!(windows) { "ssh-keygen.exe" } else { "ssh-keygen" });
            cmd.args(["-q", "-t", "ed25519", "-N", "", "-C", comment, "-f"]).arg(k);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x0800_0000);
            }
            let out = cmd.output().context("ssh-keygen non disponibile")?;
            if !out.status.success() {
                bail!("ssh-keygen: {}", String::from_utf8_lossy(&out.stderr).trim());
            }
        }
        Ok(std::fs::read_to_string(k.with_extension("pub")).or_else(|_| std::fs::read_to_string(format!("{}.pub", k.display())))?.trim().to_string())
    }
}

// ---------------------------------------------------------------- avvisi

pub async fn send_mail(a: &AlertConfig, subject: &str, body: &str) -> Result<()> {
    use lettre::message::header::ContentType;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
    if a.smtp_host.is_empty() || a.from.is_empty() || a.to.is_empty() {
        bail!("avvisi email non configurati (server SMTP, mittente, destinatari)");
    }
    let mut m = Message::builder().from(a.from.parse().context("mittente non valido")?).subject(subject);
    for t in &a.to {
        m = m.to(t.trim().parse().with_context(|| format!("destinatario non valido: {t}"))?);
    }
    let msg = m.header(ContentType::TEXT_PLAIN).body(body.to_string())?;
    let builder = match a.security.as_str() {
        "tls" => AsyncSmtpTransport::<Tokio1Executor>::relay(&a.smtp_host)?,
        "none" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&a.smtp_host),
        _ => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&a.smtp_host)?,
    };
    let mut builder = builder.port(a.smtp_port).timeout(Some(std::time::Duration::from_secs(30)));
    if !a.user.is_empty() {
        builder = builder.credentials(Credentials::new(a.user.clone(), a.password.clone()));
    }
    builder.build().send(msg).await.context("invio email")?;
    Ok(())
}

// ---------------------------------------------------------------- esecuzione

pub struct RunResult {
    pub file: String,
    pub size: i64,
    pub records: i64,
    pub deleted: Vec<String>,
}

/// Backup completo con verifica, copia, rotazione, registro e avvisi.
pub async fn run(db: &Db, cfg: &crate::Config, public_key: &str, private_key: &str, trigger: &str) -> Result<RunResult> {
    let b = &cfg.backup;
    let run_id = db.backup_start(trigger, &b.describe()).await.ok();
    let result = async {
        let (data, m) = create(db, public_key, &cfg.organization).await?;
        // Verifica completa prima della copia: il backup si deve poter aprire.
        open(&data, private_key).context("verifica del backup")?;
        let name = file_name(m.created_unix);
        put(b, &name, &data).await?;
        let mut deleted = vec![];
        let names = list(b).await?;
        for n in prune_plan(&names, b.keep_daily, b.keep_weekly, b.keep_monthly) {
            match delete(b, &n).await {
                Ok(()) => deleted.push(n),
                Err(e) => tracing::warn!("rotazione dei backup, {n}: {e:#}"),
            }
        }
        Ok::<_, anyhow::Error>(RunResult { file: name, size: data.len() as i64, records: m.records, deleted })
    }
    .await;
    match &result {
        Ok(r) => {
            if let Some(id) = run_id {
                let _ = db.backup_finish(id, true, &r.file, r.size, r.records, "").await;
            }
            let _ = db.audit("server", "backup-ok", &r.file, &format!("{} · {} record · {} byte · {trigger}", b.describe(), r.records, r.size), "").await;
            tracing::info!(file = %r.file, "backup completato");
            if cfg.alerts.enabled && cfg.alerts.notify_success {
                let _ = send_mail(
                    &cfg.alerts,
                    &format!("[Kripta] Backup completato — {}", cfg.organization),
                    &format!("Backup {} completato.\nDestinazione: {}\nRecord: {}\nDimensione: {} byte\n", r.file, b.describe(), r.records, r.size),
                )
                .await;
            }
        }
        Err(e) => {
            let msg = format!("{e:#}");
            if let Some(id) = run_id {
                let _ = db.backup_finish(id, false, "", 0, 0, &msg).await;
            }
            let _ = db.audit("server", "backup-failed", &b.describe(), &msg, "").await;
            tracing::error!("backup non riuscito: {msg}");
            if cfg.alerts.enabled {
                if let Err(me) = send_mail(
                    &cfg.alerts,
                    &format!("[Kripta] ERRORE backup — {}", cfg.organization),
                    &format!(
                        "Il backup dell'archivio delle chiavi di ripristino NON è riuscito.\n\nDestinazione: {}\nErrore: {msg}\n\nControllare la console di Kripta Server (scheda Backup).\n",
                        b.describe()
                    ),
                )
                .await
                {
                    tracing::error!("invio dell'avviso email non riuscito: {me:#}");
                }
            }
        }
    }
    result
}

/// Secondi fino al prossimo orario HH:MM locale.
pub fn secs_until(h: u32, m: u32) -> u64 {
    use chrono::{Local, NaiveTime, TimeZone};
    let now = Local::now();
    let t = NaiveTime::from_hms_opt(h, m, 0).unwrap_or_default();
    let mut next = now.date_naive().and_time(t);
    if next <= now.naive_local() {
        next += chrono::Duration::days(1);
    }
    let next = Local.from_local_datetime(&next).earliest().unwrap_or(now + chrono::Duration::days(1));
    (next - now).num_seconds().max(1) as u64
}

/// Importa un backup in un archivio vuoto (ripristino o migrazione).
pub async fn restore_into(db: &Db, data: &[u8], private_key: &str) -> Result<Manifest> {
    let (m, tables) = open(data, private_key)?;
    db.import_all(&tables).await?;
    let counts = db.counts().await?;
    for (t, n) in counts {
        if m.tables.get(&t).copied().unwrap_or(0) != n {
            bail!("ripristino incompleto nella tabella {t}");
        }
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_roundtrip() {
        let t = 1_764_150_005;
        let n = file_name(t);
        assert_eq!(n, "kripta-backup-20251126-094005.kbk");
        assert_eq!(parse_name(&n), Some(t));
        assert_eq!(parse_name("altro.kbk"), None);
    }

    #[test]
    fn retention() {
        // Un backup al giorno per 400 giorni.
        let start = 1_700_000_000 - 1_700_000_000 % 86_400 + 7_200;
        let names: Vec<String> = (0..400).map(|d| file_name(start + d * 86_400)).collect();
        let del = prune_plan(&names, 7, 4, 12);
        let kept: Vec<&String> = names.iter().filter(|n| !del.contains(n)).collect();
        // 7 giornalieri + fino a 4 settimanali + fino a 12 mensili (con sovrapposizioni).
        assert!(kept.len() >= 12 && kept.len() <= 23, "{}", kept.len());
        // Il più recente è sempre conservato.
        assert!(kept.contains(&names.last().unwrap()));
        // Gli ultimi 7 giorni sono tutti conservati.
        for n in &names[393..] {
            assert!(kept.contains(&n));
        }
        // Più backup nello stesso giorno: resta il più recente.
        let same_day = vec![file_name(start), file_name(start + 3600)];
        assert_eq!(prune_plan(&same_day, 7, 0, 0), vec![file_name(start)]);
    }

    #[tokio::test]
    async fn create_open_restore_folder() {
        let dir = std::env::temp_dir().join(format!("kripta-bk-{}", uuid::Uuid::new_v4().simple()));
        let (sk, pk) = kripta_core::escrow::generate_keypair();
        let db = Db::open(Path::new(":memory:")).await.unwrap();
        crate::db::tests::exercise(&db).await;
        let (data, m) = create(&db, &pk, "ACME").await.unwrap();
        assert!(m.records > 0);
        let (m2, tables) = open(&data, &sk).unwrap();
        assert_eq!(m2.sha256, m.sha256);
        assert_eq!(tables.len(), crate::db::TABLES.len());
        // Chiave sbagliata e file alterato.
        let (sk2, _) = kripta_core::escrow::generate_keypair();
        assert!(open(&data, &sk2).is_err());
        let mut bad = data.clone();
        let l = bad.len();
        bad[l - 5] ^= 1;
        assert!(open(&bad, &sk).is_err());
        // Cartella: copia, elenco, rotazione.
        let mut cfg = BackupConfig::default();
        cfg.resolve(&dir);
        put(&cfg, &file_name(m.created_unix), &data).await.unwrap();
        put(&cfg, &file_name(m.created_unix - 86_400 * 40), &data).await.unwrap();
        assert_eq!(list(&cfg).await.unwrap().len(), 2);
        assert!(test_destination(&cfg).await.unwrap().contains("riuscite"));
        // Ripristino in un archivio vuoto.
        let fresh = Db::open(Path::new(":memory:")).await.unwrap();
        restore_into(&fresh, &data, &sk).await.unwrap();
        assert_eq!(fresh.counts().await.unwrap(), db.counts().await.unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

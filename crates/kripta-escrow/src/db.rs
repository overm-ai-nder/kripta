//! Archivio del server: chiavi sigillate, operatori, token, postazioni, registro di audit, backup.
//!
//! Tre motori, stesse tabelle e stesse regole:
//! * **SQLite integrato** (predefinito): un file nella cartella del server, nessuna installazione.
//! * **PostgreSQL** del cliente.
//! * **Microsoft SQL Server** del cliente.
//!
//! Le query sono scritte una volta sola con segnaposto `?` e tradotte per il motore (`$1`, `@P1`).
//! Il registro di audit è append-only su tutti i motori (trigger che rifiutano UPDATE/DELETE).
//! Una sola connessione per processo, protetta da un mutex e ricreata se cade: il carico del
//! server Kripta è minimo (decine di richieste al giorno per postazione).

use anyhow::{bail, Context, Result};
use kripta_core::escrow::EscrowMetadata;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, MutexGuard};

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

// ---------------------------------------------------------------- configurazione

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Sqlite,
    Postgres,
    Sqlserver,
}

/// Cifratura della connessione al database del cliente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DbTls {
    /// Nessuna cifratura (solo reti fidate).
    Disable,
    /// Connessione cifrata senza verifica del certificato del database (come `sslmode=require`).
    #[default]
    Require,
    /// Connessione cifrata e certificato verificato (CA indicata in `ca_file` o CA di sistema).
    Verify,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    #[serde(default)]
    pub kind: Kind,
    /// SQLite: percorso del file.
    #[serde(default)]
    pub path: PathBuf,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub database: String,
    #[serde(default)]
    pub user: String,
    /// File (permessi 0600) con la password del database.
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    /// Password in chiaro: solo per le prove o per il wizard prima di salvarla in `password_file`.
    #[serde(default, skip_serializing)]
    pub password: Option<String>,
    #[serde(default)]
    pub tls: DbTls,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

impl StorageConfig {
    pub fn sqlite(path: impl Into<PathBuf>) -> Self {
        StorageConfig {
            kind: Kind::Sqlite,
            path: path.into(),
            host: String::new(),
            port: 0,
            database: String::new(),
            user: String::new(),
            password_file: None,
            password: None,
            tls: DbTls::Require,
            ca_file: None,
        }
    }

    pub fn default_port(kind: Kind) -> u16 {
        match kind {
            Kind::Sqlite => 0,
            Kind::Postgres => 5432,
            Kind::Sqlserver => 1433,
        }
    }

    fn password_value(&self) -> Result<String> {
        if let Some(p) = &self.password {
            return Ok(p.clone());
        }
        match &self.password_file {
            Some(f) => Ok(std::fs::read_to_string(f)
                .with_context(|| format!("lettura password del database {}", f.display()))?
                .trim_end_matches(['\r', '\n'])
                .to_string()),
            None => Ok(String::new()),
        }
    }

    /// Descrizione senza segreti (portale, app, log).
    pub fn describe(&self) -> String {
        match self.kind {
            Kind::Sqlite => format!("SQLite integrato ({})", self.path.display()),
            Kind::Postgres => format!("PostgreSQL {}@{}:{}/{}", self.user, self.host, self.port, self.database),
            Kind::Sqlserver => format!("SQL Server {}@{}:{}/{}", self.user, self.host, self.port, self.database),
        }
    }
}

// ---------------------------------------------------------------- valori e connessioni

/// Valore di un parametro o di una colonna (le tabelle usano solo interi a 64 bit e testo).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum V {
    I(i64),
    S(String),
    Null,
}

impl V {
    pub fn i(&self) -> i64 {
        match self {
            V::I(i) => *i,
            V::S(s) => s.parse().unwrap_or(0),
            V::Null => 0,
        }
    }
    pub fn s(&self) -> String {
        match self {
            V::S(s) => s.clone(),
            V::I(i) => i.to_string(),
            V::Null => String::new(),
        }
    }
}
impl From<i64> for V {
    fn from(v: i64) -> Self {
        V::I(v)
    }
}
impl From<&str> for V {
    fn from(v: &str) -> Self {
        V::S(v.to_string())
    }
}
impl From<String> for V {
    fn from(v: String) -> Self {
        V::S(v)
    }
}
impl From<&String> for V {
    fn from(v: &String) -> Self {
        V::S(v.clone())
    }
}

pub type Row = Vec<V>;

type MsClient = tiberius::Client<tokio_util::compat::Compat<tokio::net::TcpStream>>;

enum Conn {
    Sqlite(rusqlite::Connection),
    Pg(tokio_postgres::Client),
    Ms(Box<MsClient>),
}

/// Connessione in uso (mutex acquisito): tutte le operazioni passano da qui, transazioni comprese.
pub struct Tx<'a> {
    guard: MutexGuard<'a, Option<Conn>>,
    kind: Kind,
}

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Option<Conn>>>,
    pub cfg: StorageConfig,
}

/// `?` → `$1, $2…` (PostgreSQL) o `@P1, @P2…` (SQL Server). Ignora i `?` dentro le stringe tra apici.
fn translate(sql: &str, kind: Kind) -> String {
    if kind == Kind::Sqlite {
        return sql.to_string();
    }
    let mut out = String::with_capacity(sql.len() + 16);
    let mut n = 0;
    let mut in_str = false;
    for c in sql.chars() {
        match c {
            '\'' => {
                in_str = !in_str;
                out.push(c);
            }
            '?' if !in_str => {
                n += 1;
                out.push_str(&if kind == Kind::Postgres { format!("${n}") } else { format!("@P{n}") });
            }
            _ => out.push(c),
        }
    }
    out
}

async fn connect(cfg: &StorageConfig) -> Result<Conn> {
    match cfg.kind {
        Kind::Sqlite => {
            let c = rusqlite::Connection::open(&cfg.path).with_context(|| format!("apertura database {}", cfg.path.display()))?;
            c.busy_timeout(Duration::from_secs(10))?;
            c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
            Ok(Conn::Sqlite(c))
        }
        Kind::Postgres => connect_pg(cfg).await.map(Conn::Pg),
        Kind::Sqlserver => connect_ms(cfg).await.map(|c| Conn::Ms(Box::new(c))),
    }
}

/// Verificatore che accetta qualsiasi certificato (modalità `require`: cifratura senza verifica).
#[derive(Debug)]
struct NoVerify(rustls::crypto::WebPkiSupportedAlgorithms);
impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.supported_schemes()
    }
}

fn pg_tls_config(cfg: &StorageConfig) -> Result<rustls::ClientConfig> {
    use rustls::pki_types::pem::PemObject;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let b = rustls::ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?;
    Ok(match cfg.tls {
        DbTls::Verify => {
            let mut roots = rustls::RootCertStore::empty();
            match &cfg.ca_file {
                Some(ca) => {
                    for c in rustls::pki_types::CertificateDer::pem_file_iter(ca)? {
                        roots.add(c?)?;
                    }
                }
                None => {
                    for c in rustls_native_certs::load_native_certs().certs {
                        let _ = roots.add(c);
                    }
                }
            }
            b.with_root_certificates(roots).with_no_client_auth()
        }
        _ => b.dangerous().with_custom_certificate_verifier(Arc::new(NoVerify(provider.signature_verification_algorithms))).with_no_client_auth(),
    })
}

async fn connect_pg(cfg: &StorageConfig) -> Result<tokio_postgres::Client> {
    let mut pc = tokio_postgres::Config::new();
    pc.host(&cfg.host)
        .port(if cfg.port == 0 { 5432 } else { cfg.port })
        .user(&cfg.user)
        .password(cfg.password_value()?)
        .dbname(&cfg.database)
        .application_name("kripta-server")
        .connect_timeout(Duration::from_secs(10));
    let client = if cfg.tls == DbTls::Disable {
        let (client, conn) = pc.connect(tokio_postgres::NoTls).await.context("connessione a PostgreSQL")?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::warn!("PostgreSQL: {e}");
            }
        });
        client
    } else {
        pc.ssl_mode(tokio_postgres::config::SslMode::Require);
        let tls = tokio_postgres_rustls::MakeRustlsConnect::new(pg_tls_config(cfg)?);
        let (client, conn) = pc.connect(tls).await.context("connessione a PostgreSQL (TLS)")?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::warn!("PostgreSQL: {e}");
            }
        });
        client
    };
    Ok(client)
}

async fn connect_ms(cfg: &StorageConfig) -> Result<MsClient> {
    use tokio_util::compat::TokioAsyncWriteCompatExt;
    let mut mc = tiberius::Config::new();
    mc.host(&cfg.host);
    mc.port(if cfg.port == 0 { 1433 } else { cfg.port });
    mc.database(&cfg.database);
    mc.application_name("kripta-server");
    mc.authentication(tiberius::AuthMethod::sql_server(&cfg.user, cfg.password_value()?));
    match cfg.tls {
        DbTls::Disable => mc.encryption(tiberius::EncryptionLevel::Off),
        DbTls::Require => {
            mc.encryption(tiberius::EncryptionLevel::Required);
            mc.trust_cert();
        }
        DbTls::Verify => {
            mc.encryption(tiberius::EncryptionLevel::Required);
            if let Some(ca) = &cfg.ca_file {
                mc.trust_cert_ca(ca.display().to_string());
            }
        }
    }
    let tcp = tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(mc.get_addr()))
        .await
        .context("connessione a SQL Server: tempo scaduto")?
        .context("connessione a SQL Server")?;
    tcp.set_nodelay(true)?;
    let client = tiberius::Client::connect(mc, tcp.compat_write()).await.context("accesso a SQL Server")?;
    Ok(client)
}

fn sqlite_values(p: &[V]) -> Vec<rusqlite::types::Value> {
    p.iter()
        .map(|v| match v {
            V::I(i) => rusqlite::types::Value::Integer(*i),
            V::S(s) => rusqlite::types::Value::Text(s.clone()),
            V::Null => rusqlite::types::Value::Null,
        })
        .collect()
}

fn pg_params(p: &[V]) -> Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> {
    p.iter()
        .map(|v| -> Box<dyn tokio_postgres::types::ToSql + Sync + Send> {
            match v {
                V::I(i) => Box::new(*i),
                V::S(s) => Box::new(s.clone()),
                V::Null => Box::new(Option::<String>::None),
            }
        })
        .collect()
}

fn ms_query<'a>(sql: &'a str, p: &[V]) -> tiberius::Query<'a> {
    let mut q = tiberius::Query::new(sql);
    for v in p {
        match v {
            V::I(i) => q.bind(*i),
            V::S(s) => q.bind(s.clone()),
            V::Null => q.bind(Option::<String>::None),
        }
    }
    q
}

fn ms_value(c: tiberius::ColumnData<'static>) -> V {
    use tiberius::ColumnData as C;
    match c {
        C::I64(Some(i)) => V::I(i),
        C::I32(Some(i)) => V::I(i as i64),
        C::I16(Some(i)) => V::I(i as i64),
        C::U8(Some(i)) => V::I(i as i64),
        C::Bit(Some(b)) => V::I(b as i64),
        C::String(Some(s)) => V::S(s.into_owned()),
        _ => V::Null,
    }
}

impl Tx<'_> {
    fn conn(&mut self) -> &mut Conn {
        self.guard.as_mut().expect("connessione")
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Esegue un'istruzione; restituisce le righe modificate.
    pub async fn exec(&mut self, sql: &str, p: &[V]) -> Result<u64> {
        let kind = self.kind;
        let sql = translate(sql, kind);
        match self.conn() {
            Conn::Sqlite(c) => Ok(c.execute(&sql, rusqlite::params_from_iter(sqlite_values(p)))? as u64),
            Conn::Pg(c) => {
                let params = pg_params(p);
                let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
                    params.iter().map(|b| b.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync)).collect();
                Ok(c.execute(sql.as_str(), &refs).await?)
            }
            Conn::Ms(c) => Ok(ms_query(&sql, p).execute(c.as_mut()).await?.total()),
        }
    }

    /// Esegue una query e restituisce tutte le righe.
    pub async fn query(&mut self, sql: &str, p: &[V]) -> Result<Vec<Row>> {
        let kind = self.kind;
        let sql = translate(sql, kind);
        match self.conn() {
            Conn::Sqlite(c) => {
                let mut st = c.prepare(&sql)?;
                let n = st.column_count();
                let rows = st.query_map(rusqlite::params_from_iter(sqlite_values(p)), |r| {
                    let mut row = Vec::with_capacity(n);
                    for i in 0..n {
                        row.push(match r.get_ref(i)? {
                            rusqlite::types::ValueRef::Integer(i) => V::I(i),
                            rusqlite::types::ValueRef::Text(t) => V::S(String::from_utf8_lossy(t).into_owned()),
                            rusqlite::types::ValueRef::Real(f) => V::I(f as i64),
                            _ => V::Null,
                        });
                    }
                    Ok(row)
                })?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            }
            Conn::Pg(c) => {
                let params = pg_params(p);
                let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
                    params.iter().map(|b| b.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync)).collect();
                let rows = c.query(sql.as_str(), &refs).await?;
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    let mut row = Vec::with_capacity(r.len());
                    for (i, col) in r.columns().iter().enumerate() {
                        use tokio_postgres::types::Type;
                        row.push(match *col.type_() {
                            Type::INT8 => r.get::<_, Option<i64>>(i).map(V::I).unwrap_or(V::Null),
                            Type::INT4 => r.get::<_, Option<i32>>(i).map(|v| V::I(v as i64)).unwrap_or(V::Null),
                            Type::INT2 => r.get::<_, Option<i16>>(i).map(|v| V::I(v as i64)).unwrap_or(V::Null),
                            Type::BOOL => r.get::<_, Option<bool>>(i).map(|v| V::I(v as i64)).unwrap_or(V::Null),
                            _ => r.get::<_, Option<String>>(i).map(V::S).unwrap_or(V::Null),
                        });
                    }
                    out.push(row);
                }
                Ok(out)
            }
            Conn::Ms(c) => {
                let rows = ms_query(&sql, p).query(c.as_mut()).await?.into_first_result().await?;
                Ok(rows.into_iter().map(|r| r.into_iter().map(ms_value).collect()).collect())
            }
        }
    }

    pub async fn query_one(&mut self, sql: &str, p: &[V]) -> Result<Option<Row>> {
        Ok(self.query(sql, p).await?.into_iter().next())
    }

    /// Istruzioni senza parametri, anche multiple (schema).
    pub async fn batch(&mut self, sql: &str) -> Result<()> {
        match self.conn() {
            Conn::Sqlite(c) => c.execute_batch(sql)?,
            Conn::Pg(c) => c.batch_execute(sql).await?,
            Conn::Ms(c) => {
                c.simple_query(sql).await?.into_results().await?;
            }
        }
        Ok(())
    }

    /// INSERT che restituisce l'id generato.
    pub async fn insert_id(&mut self, table: &str, cols: &[&str], p: &[V]) -> Result<i64> {
        let marks = vec!["?"; cols.len()].join(",");
        let c = cols.join(", ");
        match self.kind {
            Kind::Sqlite => {
                self.exec(&format!("INSERT INTO {table} ({c}) VALUES ({marks})"), p).await?;
                let r = self.query_one("SELECT last_insert_rowid()", &[]).await?.context("id")?;
                Ok(r[0].i())
            }
            Kind::Postgres => {
                let r = self.query_one(&format!("INSERT INTO {table} ({c}) VALUES ({marks}) RETURNING id"), p).await?.context("id")?;
                Ok(r[0].i())
            }
            Kind::Sqlserver => {
                let r = self
                    .query_one(&format!("INSERT INTO {table} ({c}) OUTPUT INSERTED.id VALUES ({marks})"), p)
                    .await?
                    .context("id")?;
                Ok(r[0].i())
            }
        }
    }

    pub async fn begin(&mut self) -> Result<()> {
        match self.kind {
            Kind::Sqlite => self.batch("BEGIN IMMEDIATE").await,
            Kind::Postgres => self.batch("BEGIN").await,
            Kind::Sqlserver => self.batch("BEGIN TRANSACTION").await,
        }
    }
    pub async fn commit(&mut self) -> Result<()> {
        match self.kind {
            Kind::Sqlserver => self.batch("COMMIT TRANSACTION").await,
            _ => self.batch("COMMIT").await,
        }
    }
    pub async fn rollback(&mut self) {
        let r = match self.kind {
            Kind::Sqlserver => self.batch("IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION").await,
            _ => self.batch("ROLLBACK").await,
        };
        if let Err(e) = r {
            tracing::debug!("rollback: {e}");
        }
    }

    /// `LIMIT n` nel dialetto del motore (n è sempre un intero interno, mai un dato dell'utente).
    pub fn limit(&self, n: i64) -> String {
        match self.kind {
            Kind::Sqlserver => format!("OFFSET 0 ROWS FETCH NEXT {n} ROWS ONLY"),
            _ => format!("LIMIT {n}"),
        }
    }

    /// Clausola LIKE con escape coerente sui tre motori.
    pub fn like(&self, q: &str) -> String {
        let mut e = q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
        if self.kind == Kind::Sqlserver {
            e = e.replace('[', "\\[");
        }
        format!("%{e}%")
    }
}

// ---------------------------------------------------------------- schema

const SCHEMA_VERSION: i64 = 2;

fn schema_sqlite() -> &'static str {
    "CREATE TABLE IF NOT EXISTS escrow (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       volume_id TEXT NOT NULL, created_unix INTEGER NOT NULL, received_unix INTEGER NOT NULL,
       hostname TEXT NOT NULL, username TEXT NOT NULL, os TEXT NOT NULL,
       device_label TEXT NOT NULL, device_model TEXT NOT NULL, device_serial TEXT NOT NULL, device_size INTEGER NOT NULL,
       app_version TEXT NOT NULL, client_ip TEXT NOT NULL, sealed TEXT NOT NULL, device_id TEXT NOT NULL DEFAULT '');
     CREATE INDEX IF NOT EXISTS escrow_volume ON escrow(volume_id);
     CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
     CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
       action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL, ip TEXT NOT NULL);
     CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
     CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
     CREATE TABLE IF NOT EXISTS tokens (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, token_sha256 TEXT NOT NULL UNIQUE,
       created_unix INTEGER NOT NULL, created_by TEXT NOT NULL, expires_unix INTEGER NOT NULL DEFAULT 0,
       max_uses INTEGER NOT NULL DEFAULT 0, uses INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0);
     CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, cert_sha256 TEXT NOT NULL UNIQUE, hostname TEXT NOT NULL, os TEXT NOT NULL,
       username TEXT NOT NULL, app_version TEXT NOT NULL, token_id INTEGER NOT NULL, enrolled_unix INTEGER NOT NULL,
       last_seen_unix INTEGER NOT NULL, last_ip TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
       revoked_unix INTEGER NOT NULL DEFAULT 0, revoked_by TEXT NOT NULL DEFAULT '');
     CREATE TABLE IF NOT EXISTS backup_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, started_unix INTEGER NOT NULL,
       finished_unix INTEGER NOT NULL DEFAULT 0, ok INTEGER NOT NULL DEFAULT 0, trigger TEXT NOT NULL, destination TEXT NOT NULL,
       file TEXT NOT NULL DEFAULT '', size INTEGER NOT NULL DEFAULT 0, records INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '');
     CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);"
}

fn schema_postgres() -> &'static str {
    "CREATE TABLE IF NOT EXISTS escrow (
       id BIGSERIAL PRIMARY KEY,
       volume_id TEXT NOT NULL, created_unix BIGINT NOT NULL, received_unix BIGINT NOT NULL,
       hostname TEXT NOT NULL, username TEXT NOT NULL, os TEXT NOT NULL,
       device_label TEXT NOT NULL, device_model TEXT NOT NULL, device_serial TEXT NOT NULL, device_size BIGINT NOT NULL,
       app_version TEXT NOT NULL, client_ip TEXT NOT NULL, sealed TEXT NOT NULL, device_id TEXT NOT NULL DEFAULT '');
     CREATE INDEX IF NOT EXISTS escrow_volume ON escrow(volume_id);
     CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, role TEXT NOT NULL, active BIGINT NOT NULL DEFAULT 1);
     CREATE TABLE IF NOT EXISTS audit (id BIGSERIAL PRIMARY KEY, ts BIGINT NOT NULL, actor TEXT NOT NULL,
       action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL, ip TEXT NOT NULL);
     CREATE OR REPLACE FUNCTION kripta_audit_append_only() RETURNS trigger LANGUAGE plpgsql AS
       $$ BEGIN RAISE EXCEPTION 'audit is append-only'; END $$;
     DROP TRIGGER IF EXISTS audit_append_only ON audit;
     CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON audit FOR EACH ROW EXECUTE FUNCTION kripta_audit_append_only();
     DROP TRIGGER IF EXISTS audit_no_truncate ON audit;
     CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit FOR EACH STATEMENT EXECUTE FUNCTION kripta_audit_append_only();
     CREATE TABLE IF NOT EXISTS tokens (id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, token_sha256 TEXT NOT NULL UNIQUE,
       created_unix BIGINT NOT NULL, created_by TEXT NOT NULL, expires_unix BIGINT NOT NULL DEFAULT 0,
       max_uses BIGINT NOT NULL DEFAULT 0, uses BIGINT NOT NULL DEFAULT 0, revoked BIGINT NOT NULL DEFAULT 0);
     CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, cert_sha256 TEXT NOT NULL UNIQUE, hostname TEXT NOT NULL, os TEXT NOT NULL,
       username TEXT NOT NULL, app_version TEXT NOT NULL, token_id BIGINT NOT NULL, enrolled_unix BIGINT NOT NULL,
       last_seen_unix BIGINT NOT NULL, last_ip TEXT NOT NULL, revoked BIGINT NOT NULL DEFAULT 0,
       revoked_unix BIGINT NOT NULL DEFAULT 0, revoked_by TEXT NOT NULL DEFAULT '');
     CREATE TABLE IF NOT EXISTS backup_runs (id BIGSERIAL PRIMARY KEY, started_unix BIGINT NOT NULL,
       finished_unix BIGINT NOT NULL DEFAULT 0, ok BIGINT NOT NULL DEFAULT 0, trigger TEXT NOT NULL, destination TEXT NOT NULL,
       file TEXT NOT NULL DEFAULT '', size BIGINT NOT NULL DEFAULT 0, records BIGINT NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '');
     CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);"
}

fn schema_sqlserver() -> &'static str {
    "IF OBJECT_ID('escrow','U') IS NULL CREATE TABLE escrow (
       id BIGINT IDENTITY(1,1) PRIMARY KEY,
       volume_id NVARCHAR(64) NOT NULL, created_unix BIGINT NOT NULL, received_unix BIGINT NOT NULL,
       hostname NVARCHAR(256) NOT NULL, username NVARCHAR(256) NOT NULL, os NVARCHAR(64) NOT NULL,
       device_label NVARCHAR(512) NOT NULL, device_model NVARCHAR(512) NOT NULL, device_serial NVARCHAR(256) NOT NULL, device_size BIGINT NOT NULL,
       app_version NVARCHAR(64) NOT NULL, client_ip NVARCHAR(64) NOT NULL, sealed NVARCHAR(MAX) NOT NULL, device_id NVARCHAR(64) NOT NULL DEFAULT '');
     IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name='escrow_volume') CREATE INDEX escrow_volume ON escrow(volume_id);
     IF OBJECT_ID('users','U') IS NULL CREATE TABLE users (username NVARCHAR(256) PRIMARY KEY, pw_hash NVARCHAR(512) NOT NULL,
       role NVARCHAR(32) NOT NULL, active BIGINT NOT NULL DEFAULT 1);
     IF OBJECT_ID('audit','U') IS NULL CREATE TABLE audit (id BIGINT IDENTITY(1,1) PRIMARY KEY, ts BIGINT NOT NULL, actor NVARCHAR(256) NOT NULL,
       action NVARCHAR(64) NOT NULL, target NVARCHAR(512) NOT NULL, detail NVARCHAR(MAX) NOT NULL, ip NVARCHAR(64) NOT NULL);
     IF OBJECT_ID('audit_append_only','TR') IS NULL EXEC('CREATE TRIGGER audit_append_only ON audit INSTEAD OF UPDATE, DELETE AS BEGIN THROW 50000, ''audit is append-only'', 1; END');
     IF OBJECT_ID('tokens','U') IS NULL CREATE TABLE tokens (id BIGINT IDENTITY(1,1) PRIMARY KEY, name NVARCHAR(256) NOT NULL,
       token_sha256 NVARCHAR(64) NOT NULL UNIQUE, created_unix BIGINT NOT NULL, created_by NVARCHAR(256) NOT NULL,
       expires_unix BIGINT NOT NULL DEFAULT 0, max_uses BIGINT NOT NULL DEFAULT 0, uses BIGINT NOT NULL DEFAULT 0, revoked BIGINT NOT NULL DEFAULT 0);
     IF OBJECT_ID('devices','U') IS NULL CREATE TABLE devices (id NVARCHAR(64) PRIMARY KEY, cert_sha256 NVARCHAR(128) NOT NULL UNIQUE,
       hostname NVARCHAR(256) NOT NULL, os NVARCHAR(64) NOT NULL, username NVARCHAR(256) NOT NULL, app_version NVARCHAR(64) NOT NULL,
       token_id BIGINT NOT NULL, enrolled_unix BIGINT NOT NULL, last_seen_unix BIGINT NOT NULL, last_ip NVARCHAR(64) NOT NULL,
       revoked BIGINT NOT NULL DEFAULT 0, revoked_unix BIGINT NOT NULL DEFAULT 0, revoked_by NVARCHAR(256) NOT NULL DEFAULT '');
     IF OBJECT_ID('backup_runs','U') IS NULL CREATE TABLE backup_runs (id BIGINT IDENTITY(1,1) PRIMARY KEY, started_unix BIGINT NOT NULL,
       finished_unix BIGINT NOT NULL DEFAULT 0, ok BIGINT NOT NULL DEFAULT 0, [trigger] NVARCHAR(32) NOT NULL, destination NVARCHAR(512) NOT NULL,
       [file] NVARCHAR(512) NOT NULL DEFAULT '', size BIGINT NOT NULL DEFAULT 0, records BIGINT NOT NULL DEFAULT 0, error NVARCHAR(MAX) NOT NULL DEFAULT '');
     IF OBJECT_ID('meta','U') IS NULL CREATE TABLE meta (k NVARCHAR(128) PRIMARY KEY, v NVARCHAR(MAX) NOT NULL);"
}

/// Tabelle esportate dai backup, nell'ordine di importazione, con le colonne.
pub const TABLES: &[(&str, &[&str])] = &[
    ("users", &["username", "pw_hash", "role", "active"]),
    ("tokens", &["id", "name", "token_sha256", "created_unix", "created_by", "expires_unix", "max_uses", "uses", "revoked"]),
    (
        "devices",
        &[
            "id", "cert_sha256", "hostname", "os", "username", "app_version", "token_id", "enrolled_unix", "last_seen_unix", "last_ip",
            "revoked", "revoked_unix", "revoked_by",
        ],
    ),
    (
        "escrow",
        &[
            "id", "volume_id", "created_unix", "received_unix", "hostname", "username", "os", "device_label", "device_model", "device_serial",
            "device_size", "app_version", "client_ip", "sealed", "device_id",
        ],
    ),
    ("audit", &["id", "ts", "actor", "action", "target", "detail", "ip"]),
];

/// Nome di colonna sicuro nel dialetto (SQL Server: `trigger` e `file` sono parole riservate).
fn col(kind: Kind, c: &str) -> String {
    if kind == Kind::Sqlserver && matches!(c, "trigger" | "file") {
        format!("[{c}]")
    } else {
        c.to_string()
    }
}

// ---------------------------------------------------------------- righe

#[derive(Serialize)]
pub struct EscrowRow {
    pub id: i64,
    pub volume_id: String,
    pub created_unix: i64,
    pub received_unix: i64,
    pub hostname: String,
    pub username: String,
    pub os: String,
    pub device_label: String,
    pub device_model: String,
    pub device_serial: String,
    pub device_size: i64,
    pub app_version: String,
    pub client_ip: String,
}

#[derive(Serialize)]
pub struct AuditRow {
    pub id: i64,
    pub ts: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
    pub ip: String,
}

pub struct User {
    pub username: String,
    pub pw_hash: String,
    pub role: String,
}

#[derive(Serialize)]
pub struct TokenRow {
    pub id: i64,
    pub name: String,
    pub created_unix: i64,
    pub created_by: String,
    pub expires_unix: i64,
    pub max_uses: i64,
    pub uses: i64,
    pub revoked: bool,
}

#[derive(Serialize, Clone)]
pub struct DeviceRow {
    pub id: String,
    pub cert_sha256: String,
    pub hostname: String,
    pub os: String,
    pub username: String,
    pub app_version: String,
    pub token_id: i64,
    pub token_name: String,
    pub enrolled_unix: i64,
    pub last_seen_unix: i64,
    pub last_ip: String,
    pub revoked: bool,
    pub revoked_unix: i64,
    pub revoked_by: String,
}

#[derive(Serialize, Clone)]
pub struct BackupRun {
    pub id: i64,
    pub started_unix: i64,
    pub finished_unix: i64,
    pub ok: bool,
    pub trigger: String,
    pub destination: String,
    pub file: String,
    pub size: i64,
    pub records: i64,
    pub error: String,
}

pub struct NewDevice<'a> {
    pub id: &'a str,
    pub cert_sha256: &'a str,
    pub hostname: &'a str,
    pub os: &'a str,
    pub username: &'a str,
    pub app_version: &'a str,
    pub ip: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum EnrollOutcome {
    /// Nuova postazione registrata (il token ha consumato un utilizzo).
    Enrolled,
    /// Postazione già registrata con lo stesso certificato: nessun utilizzo consumato.
    AlreadyEnrolled,
    TokenInvalid,
    TokenExpired,
    TokenExhausted,
    DeviceRevoked,
    /// Stesso ID postazione ma certificato diverso (possibile clonazione).
    Conflict,
}

const ESCROW_COLS: &str = "id, volume_id, created_unix, received_unix, hostname, username, os, \
     device_label, device_model, device_serial, device_size, app_version, client_ip";

fn map_escrow(r: &Row) -> EscrowRow {
    EscrowRow {
        id: r[0].i(),
        volume_id: r[1].s(),
        created_unix: r[2].i(),
        received_unix: r[3].i(),
        hostname: r[4].s(),
        username: r[5].s(),
        os: r[6].s(),
        device_label: r[7].s(),
        device_model: r[8].s(),
        device_serial: r[9].s(),
        device_size: r[10].i(),
        app_version: r[11].s(),
        client_ip: r[12].s(),
    }
}

const DEVICE_COLS: &str = "d.id, d.cert_sha256, d.hostname, d.os, d.username, d.app_version, d.token_id, \
     COALESCE(t.name, ''), d.enrolled_unix, d.last_seen_unix, d.last_ip, d.revoked, d.revoked_unix, d.revoked_by";

fn map_device(r: &Row) -> DeviceRow {
    DeviceRow {
        id: r[0].s(),
        cert_sha256: r[1].s(),
        hostname: r[2].s(),
        os: r[3].s(),
        username: r[4].s(),
        app_version: r[5].s(),
        token_id: r[6].i(),
        token_name: r[7].s(),
        enrolled_unix: r[8].i(),
        last_seen_unix: r[9].i(),
        last_ip: r[10].s(),
        revoked: r[11].i() != 0,
        revoked_unix: r[12].i(),
        revoked_by: r[13].s(),
    }
}

// ---------------------------------------------------------------- Db

impl Db {
    /// SQLite su file (compatibilità con la 1.x e con i test).
    pub async fn open(path: &Path) -> Result<Self> {
        Self::connect(StorageConfig::sqlite(path)).await
    }

    /// Apre l'archivio e crea/aggiorna lo schema.
    pub async fn connect(cfg: StorageConfig) -> Result<Self> {
        let conn = connect(&cfg).await?;
        let db = Db { conn: Arc::new(Mutex::new(Some(conn))), cfg };
        db.migrate().await?;
        Ok(db)
    }

    /// Prova di connessione e di permessi (crea lo schema se manca). Usata dal wizard.
    pub async fn test(cfg: &StorageConfig) -> Result<String> {
        let db = Self::connect(cfg.clone()).await?;
        let mut t = db.lock().await?;
        let n = t.query_one("SELECT COUNT(*) FROM escrow", &[]).await?.map(|r| r[0].i()).unwrap_or(0);
        Ok(format!("{} — {n} chiavi archiviate", cfg.describe()))
    }

    /// Acquisisce la connessione (ricreandola se è caduta).
    pub async fn lock(&self) -> Result<Tx<'_>> {
        let mut guard = self.conn.lock().await;
        let alive = match guard.as_ref() {
            Some(Conn::Pg(c)) => !c.is_closed(),
            Some(_) => true,
            None => false,
        };
        if !alive {
            *guard = Some(connect(&self.cfg).await?);
        }
        Ok(Tx { guard, kind: self.cfg.kind })
    }

    /// Dopo un errore di rete la connessione viene scartata e ricreata alla richiesta successiva.
    async fn reset_on_error<T>(&self, r: Result<T>) -> Result<T> {
        if r.is_err() && self.cfg.kind != Kind::Sqlite {
            *self.conn.lock().await = None;
        }
        r
    }

    async fn migrate(&self) -> Result<()> {
        let mut t = self.lock().await?;
        match t.kind {
            Kind::Sqlite => {
                // Migrazione dalla 1.2: colonna con la postazione che ha depositato la chiave.
                if t.query_one("SELECT 1 FROM sqlite_master WHERE type='table' AND name='escrow'", &[]).await?.is_some()
                    && t.query_one("SELECT 1 FROM pragma_table_info('escrow') WHERE name='device_id'", &[]).await?.is_none()
                {
                    t.batch("ALTER TABLE escrow ADD COLUMN device_id TEXT NOT NULL DEFAULT ''").await?;
                }
                t.batch(schema_sqlite()).await?;
            }
            Kind::Postgres => t.batch(schema_postgres()).await?,
            Kind::Sqlserver => t.batch(schema_sqlserver()).await?,
        }
        let cur = t.query_one("SELECT v FROM meta WHERE k='schema_version'", &[]).await?;
        if cur.is_none() {
            t.exec("INSERT INTO meta (k, v) VALUES ('schema_version', ?)", &[SCHEMA_VERSION.to_string().into()]).await?;
        } else {
            t.exec("UPDATE meta SET v=? WHERE k='schema_version'", &[SCHEMA_VERSION.to_string().into()]).await?;
        }
        Ok(())
    }

    // ------------------------------------------------ chiavi

    pub async fn insert_escrow(&self, m: &EscrowMetadata, sealed: &str, ip: &str, device_id: &str) -> Result<i64> {
        let r = async {
            let mut t = self.lock().await?;
            t.insert_id(
                "escrow",
                &[
                    "volume_id", "created_unix", "received_unix", "hostname", "username", "os", "device_label", "device_model",
                    "device_serial", "device_size", "app_version", "client_ip", "sealed", "device_id",
                ],
                &[
                    m.volume_id.to_string().into(),
                    (m.created_unix as i64).into(),
                    now().into(),
                    (&m.hostname).into(),
                    (&m.username).into(),
                    (&m.os).into(),
                    (&m.device_label).into(),
                    (&m.device_model).into(),
                    (&m.device_serial).into(),
                    (m.device_size as i64).into(),
                    (&m.app_version).into(),
                    ip.into(),
                    sealed.into(),
                    device_id.into(),
                ],
            )
            .await
        }
        .await;
        self.reset_on_error(r).await
    }

    pub async fn search(&self, q: &str, limit: i64) -> Result<Vec<EscrowRow>> {
        let r = async {
            let mut t = self.lock().await?;
            let like = t.like(q);
            let fields = ["volume_id", "hostname", "username", "device_serial", "device_label", "device_model"];
            let cond = fields.iter().map(|f| format!("{f} LIKE ? ESCAPE '\\'")).collect::<Vec<_>>().join(" OR ");
            let mut p: Vec<V> = vec![q.into()];
            p.extend(fields.iter().map(|_| V::S(like.clone())));
            let sql = format!("SELECT {ESCROW_COLS} FROM escrow WHERE ? = '' OR {cond} ORDER BY received_unix DESC, id DESC {}", t.limit(limit));
            Ok(t.query(&sql, &p).await?.iter().map(map_escrow).collect())
        }
        .await;
        self.reset_on_error(r).await
    }

    /// Esiste un deposito per questo volume (unità cifrata da una postazione dell'organizzazione)?
    pub async fn escrow_exists(&self, volume_id: &str) -> Result<bool> {
        let r = async {
            let mut t = self.lock().await?;
            Ok(t.query_one("SELECT COUNT(*) FROM escrow WHERE volume_id=?", &[volume_id.into()]).await?.map(|r| r[0].i()).unwrap_or(0) > 0)
        }
        .await;
        self.reset_on_error(r).await
    }

    pub async fn get_sealed(&self, id: i64) -> Result<Option<(String, String)>> {
        let r = async {
            let mut t = self.lock().await?;
            Ok(t.query_one("SELECT volume_id, sealed FROM escrow WHERE id=?", &[id.into()]).await?.map(|r| (r[0].s(), r[1].s())))
        }
        .await;
        self.reset_on_error(r).await
    }

    // ------------------------------------------------ operatori

    pub async fn upsert_user(&self, username: &str, pw_hash: &str, role: &str) -> Result<()> {
        let r = async {
            let mut t = self.lock().await?;
            t.begin().await?;
            let res = async {
                let n = t
                    .exec("UPDATE users SET pw_hash=?, role=?, active=1 WHERE username=?", &[pw_hash.into(), role.into(), username.into()])
                    .await?;
                if n == 0 {
                    t.exec("INSERT INTO users (username, pw_hash, role, active) VALUES (?,?,?,1)", &[username.into(), pw_hash.into(), role.into()])
                        .await?;
                }
                Ok::<_, anyhow::Error>(())
            }
            .await;
            match res {
                Ok(()) => t.commit().await,
                Err(e) => {
                    t.rollback().await;
                    Err(e)
                }
            }
        }
        .await;
        self.reset_on_error(r).await
    }

    pub async fn disable_user(&self, username: &str) -> Result<()> {
        let r = async {
            self.lock().await?.exec("UPDATE users SET active=0 WHERE username=?", &[username.into()]).await?;
            Ok(())
        }
        .await;
        self.reset_on_error(r).await
    }

    pub async fn get_user(&self, username: &str) -> Result<Option<User>> {
        let r = async {
            let mut t = self.lock().await?;
            Ok(t.query_one("SELECT username, pw_hash, role FROM users WHERE username=? AND active=1", &[username.into()])
                .await?
                .map(|r| User { username: r[0].s(), pw_hash: r[1].s(), role: r[2].s() }))
        }
        .await;
        self.reset_on_error(r).await
    }

    // ------------------------------------------------ audit

    pub async fn audit(&self, actor: &str, action: &str, target: &str, detail: &str, ip: &str) -> Result<()> {
        let r = async {
            self.lock()
                .await?
                .exec(
                    "INSERT INTO audit (ts, actor, action, target, detail, ip) VALUES (?,?,?,?,?,?)",
                    &[now().into(), actor.into(), action.into(), target.into(), detail.into(), ip.into()],
                )
                .await?;
            Ok(())
        }
        .await;
        self.reset_on_error(r).await
    }

    pub async fn audit_list(&self, limit: i64) -> Result<Vec<AuditRow>> {
        let r = async {
            let mut t = self.lock().await?;
            let sql = format!("SELECT id, ts, actor, action, target, detail, ip FROM audit ORDER BY id DESC {}", t.limit(limit));
            Ok(t.query(&sql, &[])
                .await?
                .into_iter()
                .map(|r| AuditRow { id: r[0].i(), ts: r[1].i(), actor: r[2].s(), action: r[3].s(), target: r[4].s(), detail: r[5].s(), ip: r[6].s() })
                .collect())
        }
        .await;
        self.reset_on_error(r).await
    }

    // ------------------------------------------------ token

    pub async fn create_token(&self, name: &str, token_sha256: &str, created_by: &str, expires_unix: i64, max_uses: i64) -> Result<i64> {
        let r = async {
            let mut t = self.lock().await?;
            t.insert_id(
                "tokens",
                &["name", "token_sha256", "created_unix", "created_by", "expires_unix", "max_uses"],
                &[name.into(), token_sha256.into(), now().into(), created_by.into(), expires_unix.into(), max_uses.into()],
            )
            .await
        }
        .await;
        self.reset_on_error(r).await
    }

    pub async fn list_tokens(&self) -> Result<Vec<TokenRow>> {
        let r = async {
            let mut t = self.lock().await?;
            Ok(t.query("SELECT id, name, created_unix, created_by, expires_unix, max_uses, uses, revoked FROM tokens ORDER BY id DESC", &[])
                .await?
                .into_iter()
                .map(|r| TokenRow {
                    id: r[0].i(),
                    name: r[1].s(),
                    created_unix: r[2].i(),
                    created_by: r[3].s(),
                    expires_unix: r[4].i(),
                    max_uses: r[5].i(),
                    uses: r[6].i(),
                    revoked: r[7].i() != 0,
                })
                .collect())
        }
        .await;
        self.reset_on_error(r).await
    }

    /// Revoca un token. Restituisce il nome (None se inesistente).
    pub async fn revoke_token(&self, id: i64) -> Result<Option<String>> {
        let r = async {
            let mut t = self.lock().await?;
            let name = t.query_one("SELECT name FROM tokens WHERE id=?", &[id.into()]).await?.map(|r| r[0].s());
            t.exec("UPDATE tokens SET revoked=1 WHERE id=?", &[id.into()]).await?;
            Ok(name)
        }
        .await;
        self.reset_on_error(r).await
    }

    /// Elimina un token (file di configurazione), revocato o no: non registra più postazioni, quelle
    /// già registrate restano. Restituisce il nome (None se inesistente).
    pub async fn delete_token(&self, id: i64) -> Result<Option<String>> {
        let r = async {
            let mut t = self.lock().await?;
            let name = t.query_one("SELECT name FROM tokens WHERE id=?", &[id.into()]).await?.map(|r| r[0].s());
            if name.is_some() {
                t.exec("DELETE FROM tokens WHERE id=?", &[id.into()]).await?;
            }
            Ok(name)
        }
        .await;
        self.reset_on_error(r).await
    }

    /// Registra una postazione con un token: verifica e consumo del token in un'unica transazione.
    pub async fn enroll(&self, token_sha256: &str, d: &NewDevice<'_>) -> Result<(EnrollOutcome, i64)> {
        let r = async {
            let mut t = self.lock().await?;
            t.begin().await?;
            let res = enroll_tx(&mut t, token_sha256, d).await;
            match res {
                Ok((outcome, id, write)) => {
                    if write {
                        t.commit().await?;
                    } else {
                        t.rollback().await;
                    }
                    Ok((outcome, id))
                }
                Err(e) => {
                    t.rollback().await;
                    Err(e)
                }
            }
        }
        .await;
        self.reset_on_error(r).await
    }

    pub async fn device_by_cert(&self, cert_sha256: &str) -> Result<Option<DeviceRow>> {
        let r = async {
            let mut t = self.lock().await?;
            Ok(t.query_one(
                &format!("SELECT {DEVICE_COLS} FROM devices d LEFT JOIN tokens t ON t.id=d.token_id WHERE d.cert_sha256=?"),
                &[cert_sha256.into()],
            )
            .await?
            .as_ref()
            .map(map_device))
        }
        .await;
        self.reset_on_error(r).await
    }

    /// Aggiorna l'ultimo contatto e, se il client la comunica, la versione installata
    /// (cambia con gli aggiornamenti automatici, dopo la registrazione).
    pub async fn touch_device(&self, id: &str, ip: &str, version: Option<&str>) -> Result<()> {
        let r = async {
            let mut c = self.lock().await?;
            match version {
                Some(v) => {
                    c.exec(
                        "UPDATE devices SET last_seen_unix=?, last_ip=?, app_version=? WHERE id=?",
                        &[now().into(), ip.into(), v.into(), id.into()],
                    )
                    .await?
                }
                None => c.exec("UPDATE devices SET last_seen_unix=?, last_ip=? WHERE id=?", &[now().into(), ip.into(), id.into()]).await?,
            };
            Ok(())
        }
        .await;
        self.reset_on_error(r).await
    }

    pub async fn list_devices(&self, q: &str) -> Result<Vec<DeviceRow>> {
        let r = async {
            let mut t = self.lock().await?;
            let like = t.like(q);
            let sql = format!(
                "SELECT {DEVICE_COLS} FROM devices d LEFT JOIN tokens t ON t.id=d.token_id
                 WHERE ? = '' OR d.id LIKE ? ESCAPE '\\' OR d.hostname LIKE ? ESCAPE '\\' OR d.username LIKE ? ESCAPE '\\'
                 ORDER BY d.last_seen_unix DESC {}",
                t.limit(1000)
            );
            Ok(t.query(&sql, &[q.into(), like.clone().into(), like.clone().into(), like.into()]).await?.iter().map(map_device).collect())
        }
        .await;
        self.reset_on_error(r).await
    }

    /// Revoca una postazione. Restituisce il nome host (None se inesistente).
    pub async fn revoke_device(&self, id: &str, by: &str) -> Result<Option<String>> {
        let r = async {
            let mut t = self.lock().await?;
            let host = t.query_one("SELECT hostname FROM devices WHERE id=?", &[id.into()]).await?.map(|r| r[0].s());
            t.exec("UPDATE devices SET revoked=1, revoked_unix=?, revoked_by=? WHERE id=? AND revoked=0", &[now().into(), by.into(), id.into()])
                .await?;
            Ok(host)
        }
        .await;
        self.reset_on_error(r).await
    }

    /// Elimina una postazione (e il suo certificato), revocata o no: il server non la riconosce più
    /// (come dopo la revoca); può registrarsi di nuovo solo con un file di configurazione valido.
    /// Le chiavi di ripristino già depositate restano. Restituisce il nome host (None se inesistente).
    pub async fn delete_device(&self, id: &str) -> Result<Option<String>> {
        let r = async {
            let mut t = self.lock().await?;
            let host = t.query_one("SELECT hostname FROM devices WHERE id=?", &[id.into()]).await?.map(|r| r[0].s());
            if host.is_some() {
                t.exec("DELETE FROM devices WHERE id=?", &[id.into()]).await?;
            }
            Ok(host)
        }
        .await;
        self.reset_on_error(r).await
    }

    // ------------------------------------------------ backup: storico

    pub async fn backup_start(&self, trigger: &str, destination: &str) -> Result<i64> {
        let r = async {
            let mut t = self.lock().await?;
            let cols = ["started_unix", "trigger", "destination"].map(|c| col(t.kind, c));
            let cols: Vec<&str> = cols.iter().map(String::as_str).collect();
            t.insert_id("backup_runs", &cols, &[now().into(), trigger.into(), destination.into()]).await
        }
        .await;
        self.reset_on_error(r).await
    }

    pub async fn backup_finish(&self, id: i64, ok: bool, file: &str, size: i64, records: i64, error: &str) -> Result<()> {
        let r = async {
            let mut t = self.lock().await?;
            let f = col(t.kind, "file");
            t.exec(
                &format!("UPDATE backup_runs SET finished_unix=?, ok=?, {f}=?, size=?, records=?, error=? WHERE id=?"),
                &[now().into(), (ok as i64).into(), file.into(), size.into(), records.into(), error.into(), id.into()],
            )
            .await?;
            Ok(())
        }
        .await;
        self.reset_on_error(r).await
    }

    pub async fn backup_runs(&self, limit: i64) -> Result<Vec<BackupRun>> {
        let r = async {
            let mut t = self.lock().await?;
            let (tr, f) = (col(t.kind, "trigger"), col(t.kind, "file"));
            let sql = format!(
                "SELECT id, started_unix, finished_unix, ok, {tr}, destination, {f}, size, records, error FROM backup_runs ORDER BY id DESC {}",
                t.limit(limit)
            );
            Ok(t.query(&sql, &[])
                .await?
                .into_iter()
                .map(|r| BackupRun {
                    id: r[0].i(),
                    started_unix: r[1].i(),
                    finished_unix: r[2].i(),
                    ok: r[3].i() != 0,
                    trigger: r[4].s(),
                    destination: r[5].s(),
                    file: r[6].s(),
                    size: r[7].i(),
                    records: r[8].i(),
                    error: r[9].s(),
                })
                .collect())
        }
        .await;
        self.reset_on_error(r).await
    }

    // ------------------------------------------------ esportazione / importazione (backup e migrazione)

    /// Tutte le righe delle tabelle dati, in un'unica transazione di lettura coerente.
    pub async fn export_all(&self) -> Result<Vec<(String, Vec<Row>)>> {
        let r = async {
            let mut t = self.lock().await?;
            t.begin().await?;
            let mut out = vec![];
            for (table, cols) in TABLES {
                let order = if cols.contains(&"id") { " ORDER BY id" } else { "" };
                match t.query(&format!("SELECT {} FROM {table}{order}", cols.join(", ")), &[]).await {
                    Ok(rows) => out.push((table.to_string(), rows)),
                    Err(e) => {
                        t.rollback().await;
                        return Err(e);
                    }
                }
            }
            t.rollback().await;
            Ok(out)
        }
        .await;
        self.reset_on_error(r).await
    }

    /// Numero di righe per tabella.
    pub async fn counts(&self) -> Result<Vec<(String, i64)>> {
        let r = async {
            let mut t = self.lock().await?;
            let mut out = vec![];
            for (table, _) in TABLES {
                let n = t.query_one(&format!("SELECT COUNT(*) FROM {table}"), &[]).await?.map(|r| r[0].i()).unwrap_or(0);
                out.push((table.to_string(), n));
            }
            Ok(out)
        }
        .await;
        self.reset_on_error(r).await
    }

    /// L'archivio non contiene dati (nuovo database per un ripristino o una migrazione).
    pub async fn is_empty(&self) -> Result<bool> {
        Ok(self.counts().await?.iter().all(|(_, n)| *n == 0))
    }

    /// Importa righe esportate in un archivio vuoto, conservando gli identificativi.
    pub async fn import_all(&self, data: &[(String, Vec<Row>)]) -> Result<()> {
        if !self.is_empty().await? {
            bail!("l'archivio di destinazione contiene già dati: usare un database vuoto");
        }
        let r = async {
            let mut t = self.lock().await?;
            t.begin().await?;
            let res = async {
                for (table, rows) in data {
                    let Some((_, cols)) = TABLES.iter().find(|(n, _)| n == table) else {
                        bail!("tabella sconosciuta nel backup: {table}");
                    };
                    let identity = t.kind == Kind::Sqlserver && cols.contains(&"id") && *table != "devices";
                    if identity {
                        t.batch(&format!("SET IDENTITY_INSERT {table} ON")).await?;
                    }
                    let marks = vec!["?"; cols.len()].join(",");
                    let sql = format!("INSERT INTO {table} ({}) VALUES ({marks})", cols.join(", "));
                    for row in rows {
                        if row.len() != cols.len() {
                            bail!("riga non valida nella tabella {table}");
                        }
                        t.exec(&sql, row).await?;
                    }
                    if identity {
                        t.batch(&format!("SET IDENTITY_INSERT {table} OFF")).await?;
                    }
                    // PostgreSQL: riallinea le sequenze dopo l'inserimento di id espliciti.
                    if t.kind == Kind::Postgres && cols.contains(&"id") && *table != "devices" {
                        t.batch(&format!(
                            "SELECT setval(pg_get_serial_sequence('{table}','id'), GREATEST((SELECT COALESCE(MAX(id),0) FROM {table}), 1), (SELECT COUNT(*) FROM {table}) > 0)"
                        ))
                        .await?;
                    }
                }
                Ok::<_, anyhow::Error>(())
            }
            .await;
            match res {
                Ok(()) => t.commit().await,
                Err(e) => {
                    t.rollback().await;
                    Err(e)
                }
            }
        }
        .await;
        self.reset_on_error(r).await
    }
}

impl Db {
    /// Svuota tutte le tabelle dei dati (dopo una migrazione verso un altro server riuscita).
    pub async fn wipe_all(&self) -> Result<()> {
        let r = async {
            let mut t = self.lock().await?;
            t.begin().await?;
            let res = async {
                // Il registro di audit è append-only: il blocco si toglie solo per questa cancellazione
                // (il registro completo è stato trasferito al nuovo server) e torna subito dopo.
                let (off, on) = match t.kind {
                    Kind::Sqlite => (
                        "DROP TRIGGER IF EXISTS audit_no_delete",
                        "CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END",
                    ),
                    Kind::Postgres => ("ALTER TABLE audit DISABLE TRIGGER audit_append_only", "ALTER TABLE audit ENABLE TRIGGER audit_append_only"),
                    Kind::Sqlserver => ("DISABLE TRIGGER audit_append_only ON audit", "ENABLE TRIGGER audit_append_only ON audit"),
                };
                t.batch(off).await?;
                for (table, _) in TABLES.iter().rev() {
                    t.exec(&format!("DELETE FROM {table}"), &[]).await?;
                }
                t.exec("DELETE FROM backup_runs", &[]).await?;
                t.batch(on).await?;
                Ok::<_, anyhow::Error>(())
            }
            .await;
            match res {
                Ok(()) => t.commit().await,
                Err(e) => {
                    t.rollback().await;
                    Err(e)
                }
            }
        }
        .await;
        self.reset_on_error(r).await
    }
}

/// Corpo della transazione di registrazione. Il terzo valore indica se confermare le scritture.
async fn enroll_tx(t: &mut Tx<'_>, token_sha256: &str, d: &NewDevice<'_>) -> Result<(EnrollOutcome, i64, bool)> {
    use EnrollOutcome::*;
    // Stessa postazione già registrata con lo stesso certificato: idempotente.
    let existing = t
        .query_one("SELECT id, cert_sha256, revoked, token_id FROM devices WHERE id=? OR cert_sha256=?", &[d.id.into(), d.cert_sha256.into()])
        .await?;
    if let Some(r) = existing {
        let (id, cert, revoked, token_id) = (r[0].s(), r[1].s(), r[2].i(), r[3].i());
        if revoked != 0 {
            return Ok((DeviceRevoked, token_id, false));
        }
        if id != d.id || cert != d.cert_sha256 {
            return Ok((Conflict, token_id, false));
        }
        t.exec(
            "UPDATE devices SET hostname=?, os=?, username=?, app_version=?, last_seen_unix=?, last_ip=? WHERE id=?",
            &[d.hostname.into(), d.os.into(), d.username.into(), d.app_version.into(), now().into(), d.ip.into(), d.id.into()],
        )
        .await?;
        return Ok((AlreadyEnrolled, token_id, true));
    }
    let Some(tok) = t.query_one("SELECT id, expires_unix, max_uses, uses, revoked FROM tokens WHERE token_sha256=?", &[token_sha256.into()]).await? else {
        return Ok((TokenInvalid, 0, false));
    };
    let (token_id, expires, max_uses, uses, revoked) = (tok[0].i(), tok[1].i(), tok[2].i(), tok[3].i(), tok[4].i());
    if revoked != 0 {
        return Ok((TokenInvalid, token_id, false));
    }
    if expires != 0 && now() > expires {
        return Ok((TokenExpired, token_id, false));
    }
    // Incremento condizionato: due registrazioni simultanee non superano il limite.
    let n = t.exec("UPDATE tokens SET uses=uses+1 WHERE id=? AND (max_uses=0 OR uses<max_uses)", &[token_id.into()]).await?;
    if n == 0 || (max_uses != 0 && uses >= max_uses) {
        return Ok((TokenExhausted, token_id, false));
    }
    t.exec(
        "INSERT INTO devices (id, cert_sha256, hostname, os, username, app_version, token_id, enrolled_unix, last_seen_unix, last_ip)
         VALUES (?,?,?,?,?,?,?,?,?,?)",
        &[
            d.id.into(),
            d.cert_sha256.into(),
            d.hostname.into(),
            d.os.into(),
            d.username.into(),
            d.app_version.into(),
            token_id.into(),
            now().into(),
            now().into(),
            d.ip.into(),
        ],
    )
    .await?;
    Ok((Enrolled, token_id, true))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn dev<'a>(id: &'a str, cert: &'a str) -> NewDevice<'a> {
        NewDevice { id, cert_sha256: cert, hostname: "pc", os: "macOS", username: "u", app_version: "2", ip: "1.2.3.4" }
    }

    /// Stesso test su ogni motore (SQLite sempre; PostgreSQL / SQL Server se configurati nell'ambiente).
    pub async fn exercise(db: &Db) {
        let id = db.create_token("Amministrazione", "h1", "admin", 0, 2).await.unwrap();
        assert_eq!(db.enroll("nope", &dev("a", "ca")).await.unwrap().0, EnrollOutcome::TokenInvalid);
        assert_eq!(db.enroll("h1", &dev("a", "ca")).await.unwrap().0, EnrollOutcome::Enrolled);
        assert_eq!(db.enroll("h1", &dev("a", "ca")).await.unwrap().0, EnrollOutcome::AlreadyEnrolled);
        assert_eq!(db.enroll("h1", &dev("b", "cb")).await.unwrap().0, EnrollOutcome::Enrolled);
        assert_eq!(db.enroll("h1", &dev("c", "cc")).await.unwrap().0, EnrollOutcome::TokenExhausted);
        assert_eq!(db.enroll("h1", &dev("a", "cx")).await.unwrap().0, EnrollOutcome::Conflict);
        assert_eq!(db.list_tokens().await.unwrap()[0].uses, 2);
        db.revoke_device("a", "admin").await.unwrap();
        assert!(db.device_by_cert("ca").await.unwrap().unwrap().revoked);
        assert_eq!(db.enroll("h1", &dev("a", "ca")).await.unwrap().0, EnrollOutcome::DeviceRevoked);
        db.create_token("scaduto", "h2", "admin", 1, 0).await.unwrap();
        assert_eq!(db.enroll("h2", &dev("d", "cd")).await.unwrap().0, EnrollOutcome::TokenExpired);
        db.revoke_token(id).await.unwrap();
        assert_eq!(db.list_devices("").await.unwrap().len(), 2);
        assert_eq!(db.list_devices("pc").await.unwrap().len(), 2);
        assert_eq!(db.list_devices("100%_").await.unwrap().len(), 0);

        // Operatori (inserimento e aggiornamento) e audit append-only.
        db.upsert_user("mario", "h", "helpdesk").await.unwrap();
        db.upsert_user("mario", "h2", "admin").await.unwrap();
        assert_eq!(db.get_user("mario").await.unwrap().unwrap().role, "admin");
        db.audit("mario", "login", "", "", "1.1.1.1").await.unwrap();
        assert_eq!(db.audit_list(10).await.unwrap().len(), 1);
        assert!(db.lock().await.unwrap().exec("DELETE FROM audit", &[]).await.is_err());
        assert!(db.lock().await.unwrap().exec("UPDATE audit SET actor='x'", &[]).await.is_err());
        assert_eq!(db.audit_list(10).await.unwrap()[0].actor, "mario");

        // Chiavi.
        let m = EscrowMetadata {
            volume_id: uuid::Uuid::new_v4(),
            created_unix: 5,
            hostname: "pc-rossi".into(),
            username: "rossi".into(),
            os: "Windows".into(),
            device_label: "USB".into(),
            device_model: "Kingston [64GB]".into(),
            device_serial: "SN_1".into(),
            device_size: 1 << 30,
            app_version: "2.0.0".into(),
        };
        let eid = db.insert_escrow(&m, "sealed-data", "10.0.0.1", "a").await.unwrap();
        assert!(eid > 0);
        assert_eq!(db.search("rossi", 10).await.unwrap().len(), 1);
        assert_eq!(db.search("[64", 10).await.unwrap().len(), 1);
        assert_eq!(db.search("", 10).await.unwrap().len(), 1);
        assert_eq!(db.get_sealed(eid).await.unwrap().unwrap().1, "sealed-data");

        // Storico backup.
        let b = db.backup_start("manual", "cartella").await.unwrap();
        db.backup_finish(b, true, "f.kbk", 10, 3, "").await.unwrap();
        assert!(db.backup_runs(5).await.unwrap()[0].ok);
    }

    #[tokio::test]
    async fn sqlite_engine() {
        let db = Db::open(Path::new(":memory:")).await.unwrap();
        exercise(&db).await;
        wipe_check(&db).await;
    }

    /// Svuotamento dopo una migrazione: tutto vuoto, e il registro torna append-only.
    async fn wipe_check(db: &Db) {
        assert!(!db.is_empty().await.unwrap());
        db.wipe_all().await.unwrap();
        assert!(db.is_empty().await.unwrap());
        db.audit("t", "dopo", "", "", "").await.unwrap();
        let mut t = db.lock().await.unwrap();
        assert!(t.exec("DELETE FROM audit", &[]).await.is_err());
    }

    #[tokio::test]
    async fn export_import_roundtrip_sqlite() {
        let a = Db::open(Path::new(":memory:")).await.unwrap();
        exercise(&a).await;
        let data = a.export_all().await.unwrap();
        let b = Db::open(Path::new(":memory:")).await.unwrap();
        b.import_all(&data).await.unwrap();
        assert_eq!(a.counts().await.unwrap(), b.counts().await.unwrap());
        // Gli id si conservano e i nuovi inserimenti non collidono.
        assert_eq!(b.list_tokens().await.unwrap().len(), 2);
        b.create_token("nuovo", "h9", "admin", 0, 0).await.unwrap();
        assert!(b.import_all(&data).await.is_err(), "destinazione non vuota");
    }

    /// Eliminazione di postazioni e file di configurazione (revocati o no).
    #[tokio::test]
    async fn delete_devices_and_tokens() {
        let db = Db::open(Path::new(":memory:")).await.unwrap();
        let t1 = db.create_token("Uno", "h1", "admin", 0, 0).await.unwrap();
        let t2 = db.create_token("Due", "h2", "admin", 0, 0).await.unwrap();
        db.enroll("h1", &dev("a", "ca")).await.unwrap();
        db.enroll("h1", &dev("b", "cb")).await.unwrap();
        db.revoke_device("a", "admin").await.unwrap();
        // Revocata e attiva: entrambe eliminabili; il server non le riconosce più.
        assert_eq!(db.delete_device("a").await.unwrap().as_deref(), Some("pc"));
        assert_eq!(db.delete_device("b").await.unwrap().as_deref(), Some("pc"));
        assert_eq!(db.delete_device("b").await.unwrap(), None);
        assert!(db.device_by_cert("cb").await.unwrap().is_none());
        assert!(db.list_devices("").await.unwrap().is_empty());
        // Si può registrare di nuovo con un file valido.
        assert_eq!(db.enroll("h2", &dev("b", "cb")).await.unwrap().0, EnrollOutcome::Enrolled);
        // Token revocato e token attivo; la postazione registrata resta.
        db.revoke_token(t1).await.unwrap();
        assert_eq!(db.delete_token(t1).await.unwrap().as_deref(), Some("Uno"));
        assert_eq!(db.delete_token(t2).await.unwrap().as_deref(), Some("Due"));
        assert_eq!(db.delete_token(t2).await.unwrap(), None);
        assert!(db.list_tokens().await.unwrap().is_empty());
        assert_eq!(db.enroll("h2", &dev("c", "cc")).await.unwrap().0, EnrollOutcome::TokenInvalid);
        assert_eq!(db.list_devices("").await.unwrap().len(), 1);
    }

    #[test]
    fn placeholders() {
        assert_eq!(translate("a=? AND b='?' AND c=?", Kind::Postgres), "a=$1 AND b='?' AND c=$2");
        assert_eq!(translate("a=? AND c=?", Kind::Sqlserver), "a=@P1 AND c=@P2");
        assert_eq!(translate("a=?", Kind::Sqlite), "a=?");
    }

    fn env_cfg(prefix: &str, kind: Kind) -> Option<StorageConfig> {
        let host = std::env::var(format!("{prefix}_HOST")).ok()?;
        Some(StorageConfig {
            kind,
            path: PathBuf::new(),
            host,
            port: std::env::var(format!("{prefix}_PORT")).ok().and_then(|p| p.parse().ok()).unwrap_or(StorageConfig::default_port(kind)),
            database: std::env::var(format!("{prefix}_DB")).unwrap_or_else(|_| "kripta".into()),
            user: std::env::var(format!("{prefix}_USER")).unwrap_or_default(),
            password_file: None,
            password: std::env::var(format!("{prefix}_PASSWORD")).ok(),
            tls: match std::env::var(format!("{prefix}_TLS")).as_deref() {
                Ok("disable") => DbTls::Disable,
                Ok("verify") => DbTls::Verify,
                _ => DbTls::Require,
            },
            ca_file: None,
        })
    }

    /// `KRIPTA_TEST_PG_HOST=… KRIPTA_TEST_PG_USER=… KRIPTA_TEST_PG_PASSWORD=… cargo test -p kripta-escrow`
    /// (database vuoto dedicato ai test: le tabelle vengono create).
    #[tokio::test]
    async fn postgres_engine() {
        let Some(cfg) = env_cfg("KRIPTA_TEST_PG", Kind::Postgres) else { return };
        let db = Db::connect(cfg).await.unwrap();
        exercise(&db).await;
        let data = db.export_all().await.unwrap();
        let mem = Db::open(Path::new(":memory:")).await.unwrap();
        mem.import_all(&data).await.unwrap();
        assert_eq!(mem.counts().await.unwrap(), db.counts().await.unwrap());
        wipe_check(&db).await;
    }

    #[tokio::test]
    async fn sqlserver_engine() {
        let Some(cfg) = env_cfg("KRIPTA_TEST_MSSQL", Kind::Sqlserver) else { return };
        let db = Db::connect(cfg).await.unwrap();
        exercise(&db).await;
        let data = db.export_all().await.unwrap();
        let mem = Db::open(Path::new(":memory:")).await.unwrap();
        mem.import_all(&data).await.unwrap();
        assert_eq!(mem.counts().await.unwrap(), db.counts().await.unwrap());
        wipe_check(&db).await;
    }
}

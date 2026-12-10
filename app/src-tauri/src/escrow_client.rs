//! Comunicazione con il server Kripta e coda locale delle chiavi da depositare.
//!
//! **Formato 2 (server Kripta 2.x):** un solo canale HTTPS verso `server_host:server_port`.
//! * Il certificato del server è accettato solo se la sua impronta SHA-256 coincide con quella del
//!   file di configurazione (nessuna CA, nessun proxy di intercettazione possibile).
//! * La postazione si presenta con il proprio certificato (mTLS). Al primo contatto si registra con il
//!   token della configurazione; poi il server la riconosce dal certificato e può revocarla.
//! * Il server comunica la porta attuale: se l'amministratore la cambia, la postazione la memorizza
//!   (`endpoint.json`) e la usa da quel momento, con ritorno automatico alla porta della configurazione.
//!
//! **Formato 1.x:** `server_url` + token statico nell'header Authorization, come in precedenza.
//!
//! La coda contiene solo contenuti sigillati: l'utente non può leggerli.

use crate::config::{Config, DeviceIdentity};
use crate::protocol::KeyEscrowResult;
use anyhow::{bail, Context, Result};
use kripta_core::escrow::{EscrowMetadata, EscrowSubmission};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

// ------------------------------------------------------------------ TLS con impronta

#[derive(Debug)]
struct PinVerifier {
    pin: String,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if kripta_core::identity::fingerprint_der(end_entity.as_ref()) == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure))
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

fn tls_config(pin: &str, identity: Option<&DeviceIdentity>) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinVerifier { pin: pin.to_string(), algs: provider.signature_verification_algorithms });
    let b = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut cfg = match identity {
        Some(id) => {
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(id.cert_pem.as_bytes()).collect::<Result<_, _>>()?;
            let key = PrivateKeyDer::from_pem_slice(id.key_pem.as_bytes())?;
            b.with_client_auth_cert(certs, key)?
        }
        None => b.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

fn client(cfg: &Config) -> Result<reqwest::Client> {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("x-kripta-version", reqwest::header::HeaderValue::from_static(env!("CARGO_PKG_VERSION")));
    let b = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .connect_timeout(Duration::from_secs(8))
        .default_headers(headers);
    if cfg.is_v2() {
        let pin = cfg.pin().context(m!("err.config_pin"))?;
        let ident = crate::config::device_identity();
        return Ok(b.use_preconfigured_tls(tls_config(&pin, ident.as_ref())?).https_only(true).build()?);
    }
    let mut b = b.https_only(!cfg.allow_insecure_http);
    if !cfg.ca_certificate.is_empty() {
        let pem = std::fs::read(&cfg.ca_certificate).context(m!("err.ca_read"))?;
        b = b.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
    }
    Ok(b.build()?)
}

// ------------------------------------------------------------------ porta (migrazione)

static STATE_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Cartella dove memorizzare la porta comunicata dal server (cartella dati dell'utente).
pub fn set_state_dir(dir: PathBuf) {
    let _ = STATE_DIR.set(dir);
}

#[derive(Serialize, Deserialize)]
struct EndpointOverride {
    server_host: String,
    server_cert_sha256: String,
    port: u16,
}

fn override_path() -> Option<PathBuf> {
    // Interfaccia: cartella dati dell'utente. Servizio privilegiato: cartella di sistema di Kripta.
    Some(STATE_DIR.get().cloned().unwrap_or_else(|| crate::config::dir().join("state")).join("endpoint.json"))
}

fn saved_port(cfg: &Config) -> Option<u16> {
    let o: EndpointOverride = serde_json::from_slice(&std::fs::read(override_path()?).ok()?).ok()?;
    // Valida solo per lo stesso server (stesso nome e stesso certificato).
    (o.server_host == cfg.server_host && Some(o.server_cert_sha256) == cfg.pin() && o.port != cfg.server_port).then_some(o.port)
}

fn save_port(cfg: &Config, port: u16) {
    let Some(p) = override_path() else { return };
    if port == cfg.server_port {
        let _ = std::fs::remove_file(p);
        return;
    }
    let o = EndpointOverride { server_host: cfg.server_host.clone(), server_cert_sha256: cfg.pin().unwrap_or_default(), port };
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(p, serde_json::to_vec(&o).unwrap_or_default());
}

/// Porte da provare in ordine: quella comunicata dal server, poi quella della configurazione.
fn ports(cfg: &Config) -> Vec<Option<u16>> {
    match (cfg.is_v2(), saved_port(cfg)) {
        (true, Some(p)) => vec![Some(p), None],
        _ => vec![None],
    }
}

/// Traduce un errore del server (`{"code": …}`) in un messaggio nella lingua dell'utente.
async fn server_error(r: reqwest::Response) -> anyhow::Error {
    let status = r.status();
    let body = r.text().await.unwrap_or_default();
    let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
    match v.get("code").and_then(|c| c.as_str()) {
        Some(code @ ("token_invalid" | "token_expired" | "token_exhausted" | "device_revoked" | "device_conflict" | "device_unknown" | "server_migrating")) => {
            anyhow::anyhow!(crate::i18n::marker(&format!("err.srv_{code}"), &[]))
        }
        _ => anyhow::anyhow!(m!("err.server_rejected", v.get("error").and_then(|e| e.as_str()).map(str::to_string).unwrap_or(format!("HTTP {status}")))),
    }
}

fn net_error(e: reqwest::Error) -> anyhow::Error {
    // Certificato del server diverso da quello atteso: possibile intercettazione o server sostituito.
    let text = format!("{e:?}");
    if text.contains("ApplicationVerificationFailure") {
        return anyhow::anyhow!(m!("err.srv_pin_mismatch"));
    }
    anyhow::anyhow!(m!("err.server_unreachable", e))
}

// ------------------------------------------------------------------ API

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Hello {
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub organization: String,
    /// "registered", "unknown", "revoked", "no-cert" (formato 2); vuoto per i server 1.x.
    #[serde(default)]
    pub device: String,
}

/// Contatta il server (porta memorizzata, poi porta della configurazione) e aggiorna la porta se cambiata.
pub async fn hello(cfg: &Config) -> Result<Hello> {
    let c = client(cfg)?;
    if !cfg.is_v2() {
        let r = c.get(format!("{}/api/v1/health", cfg.base_url(None))).send().await.map_err(net_error)?;
        if !r.status().is_success() {
            bail!("server Help Desk: HTTP {}", r.status());
        }
        return Ok(Hello::default());
    }
    let mut last = None;
    for p in ports(cfg) {
        match c.get(format!("{}/api/v1/hello", cfg.base_url(p))).send().await {
            Ok(r) if r.status().is_success() => {
                let h: Hello = r.json().await.unwrap_or_default();
                if h.port != 0 {
                    save_port(cfg, h.port);
                }
                return Ok(h);
            }
            Ok(r) => last = Some(anyhow::anyhow!("HTTP {}", r.status())),
            Err(e) => last = Some(net_error(e)),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!(m!("err.server_unreachable", "?"))))
}

/// URL con la porta che ha risposto per ultima.
fn url(cfg: &Config, p: &str) -> String {
    format!("{}{p}", cfg.base_url(if cfg.is_v2() { saved_port(cfg) } else { None }))
}

/// Registra la postazione con il token della configurazione (idempotente).
pub async fn enroll(cfg: &Config) -> Result<()> {
    let id = crate::config::device_identity().context(m!("err.no_device_identity"))?;
    let body = serde_json::json!({
        "device_id": id.device_id,
        "hostname": crate::util::hostname(),
        "os": crate::util::os_name(),
        "username": crate::util::username(),
        "app_version": env!("CARGO_PKG_VERSION"),
    });
    let r = client(cfg)?
        .post(url(cfg, "/api/v1/enroll"))
        .bearer_auth(cfg.enrollment_token.trim())
        .json(&body)
        .send()
        .await
        .map_err(net_error)?;
    if !r.status().is_success() {
        return Err(server_error(r).await);
    }
    Ok(())
}

/// Stato della registrazione della postazione presso il server ("registered" dopo il successo).
pub async fn ensure_enrolled(cfg: &Config) -> Result<String> {
    if !cfg.is_v2() {
        return Ok("legacy".into());
    }
    let h = hello(cfg).await?;
    match h.device.as_str() {
        "registered" => Ok(h.device),
        "revoked" => bail!(m!("err.srv_device_revoked")),
        _ => {
            enroll(cfg).await?;
            Ok("registered".into())
        }
    }
}

/// Criteri firmati attuali dal server (JSON da passare al processo privilegiato) e loro data.
pub async fn fetch_policy(cfg: &Config) -> Result<(String, u64)> {
    let r = client(cfg)?.get(url(cfg, "/api/v1/policy")).send().await.map_err(net_error)?;
    if !r.status().is_success() {
        return Err(server_error(r).await);
    }
    let text = r.text().await?;
    let v: serde_json::Value = serde_json::from_str(&text)?;
    Ok((text, v["issued_unix"].as_u64().unwrap_or(0)))
}

/// Segnalazione all'amministrazione (minacce, stato dei criteri). Solo formato 2.
pub async fn report(cfg: &Config, kind: &str, detail: &str) -> Result<()> {
    if !cfg.is_v2() {
        return Ok(());
    }
    let r = client(cfg)?
        .post(url(cfg, "/api/v1/report"))
        .json(&serde_json::json!({ "kind": kind, "detail": detail }))
        .send()
        .await
        .map_err(net_error)?;
    if !r.status().is_success() {
        return Err(server_error(r).await);
    }
    Ok(())
}

/// Risposta del server alla richiesta di sblocco / riconoscimento di un'unità.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct UnlockAnswer {
    pub company: bool,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub keyfile: Option<String>,
    #[serde(default)]
    pub cache_days: u32,
}

/// Esito di una richiesta al server: distingue "server non raggiungibile" (si può usare la cache)
/// da "server raggiungibile che rifiuta" (no).
pub enum QueryError {
    Network(anyhow::Error),
    Rejected { revoked: bool, error: anyhow::Error },
}

/// Sblocco automatico / riconoscimento delle unità aziendali (`POST /api/v1/unlock`, mTLS).
pub async fn unlock_query(cfg: &Config, volume_id: uuid::Uuid, sealed: &str) -> Result<UnlockAnswer, QueryError> {
    let c = client(cfg).map_err(|e| QueryError::Rejected { revoked: false, error: e })?;
    let r = match c.post(url(cfg, "/api/v1/unlock")).json(&serde_json::json!({ "volume_id": volume_id, "sealed": sealed })).send().await {
        Ok(r) => r,
        Err(e) => {
            let err = net_error(e);
            // Certificato del server diverso: non è un problema di rete, niente cache.
            if format!("{err}").contains("err.srv_pin_mismatch") {
                return Err(QueryError::Rejected { revoked: false, error: err });
            }
            return Err(QueryError::Network(err));
        }
    };
    if !r.status().is_success() {
        let revoked = r.status() == reqwest::StatusCode::FORBIDDEN;
        return Err(QueryError::Rejected { revoked, error: server_error(r).await });
    }
    r.json().await.map_err(|e| QueryError::Network(e.into()))
}

pub fn build_submission(r: &KeyEscrowResult) -> EscrowSubmission {
    EscrowSubmission {
        metadata: EscrowMetadata {
            volume_id: r.volume_id,
            created_unix: r.created_unix,
            hostname: crate::util::hostname(),
            username: crate::util::username(),
            os: crate::util::os_name().into(),
            device_label: r.device_label.clone(),
            device_model: r.device_model.clone(),
            device_serial: r.device_serial.clone(),
            device_size: r.device_size,
            app_version: env!("CARGO_PKG_VERSION").into(),
        },
        sealed: r.sealed.clone(),
    }
}

pub async fn submit(cfg: &Config, sub: &EscrowSubmission) -> Result<()> {
    if cfg.is_v2() {
        ensure_enrolled(cfg).await?;
    }
    let mut req = client(cfg)?.post(url(cfg, "/api/v1/escrow")).json(sub);
    if !cfg.is_v2() {
        req = req.bearer_auth(cfg.enrollment_token.trim());
    }
    let r = req.send().await.map_err(net_error)?;
    if !r.status().is_success() {
        return Err(server_error(r).await);
    }
    Ok(())
}

fn pending_file(dir: &Path, sub: &EscrowSubmission) -> PathBuf {
    dir.join(format!("{}-{}.json", sub.metadata.volume_id, sub.metadata.created_unix))
}

/// Salva in coda (prima dell'invio, così nulla va perso se l'app si chiude).
pub fn enqueue(dir: &Path, sub: &EscrowSubmission) -> Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let p = pending_file(dir, sub);
    std::fs::write(&p, serde_json::to_vec(sub)?)?;
    Ok(p)
}

pub fn pending_count(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .map(|r| r.filter_map(|e| e.ok()).filter(|e| e.path().extension().is_some_and(|x| x == "json")).count())
        .unwrap_or(0)
}

/// Invia tutte le chiavi in coda. Restituisce (inviate, rimaste).
pub async fn flush(cfg: &Config, dir: &Path) -> (usize, usize) {
    let mut sent = 0;
    let mut left = 0;
    let Ok(rd) = std::fs::read_dir(dir) else { return (0, 0) };
    for e in rd.filter_map(|e| e.ok()) {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let Ok(sub) = std::fs::read(&p).map_err(anyhow::Error::from).and_then(|b| Ok(serde_json::from_slice::<EscrowSubmission>(&b)?))
        else {
            left += 1;
            continue;
        };
        if submit(cfg, &sub).await.is_ok() {
            let _ = std::fs::remove_file(&p);
            sent += 1;
        } else {
            left += 1;
        }
    }
    (sent, left)
}

#[cfg(all(test, debug_assertions))]
mod tests {
    //! Ciclo completo contro un vero Kripta Server (in-process, TLS integrato):
    //! configurazione firmata formato 2 → identità della postazione → registrazione mTLS →
    //! deposito di una chiave sigillata → revoca → migrazione della porta.
    use super::*;
    use kripta_escrow::db::Db;

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    #[test]
    fn enterprise_end_to_end() {
        let _l = crate::config::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("kripta-e2e-{}", uuid::Uuid::new_v4().simple()));
        let srv_dir = root.join("server");
        let cli_dir = root.join("client");
        std::fs::create_dir_all(&cli_dir).unwrap();
        std::env::set_var("KRIPTA_CONFIG", cli_dir.join("kripta.toml"));
        set_state_dir(cli_dir.join("state"));

        // --- server
        let port = free_port();
        // KRIPTA_TEST_E2E_DB=postgres|sqlserver + KRIPTA_TEST_E2E_{HOST,PORT,NAME,USER,PASSWORD}: stesso ciclo su un database vero.
        let storage = std::env::var("KRIPTA_TEST_E2E_DB").ok().map(|k| kripta_escrow::db::StorageConfig {
            kind: if k == "sqlserver" { kripta_escrow::db::Kind::Sqlserver } else { kripta_escrow::db::Kind::Postgres },
            path: Default::default(),
            host: std::env::var("KRIPTA_TEST_E2E_HOST").unwrap_or_default(),
            port: std::env::var("KRIPTA_TEST_E2E_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(0),
            database: std::env::var("KRIPTA_TEST_E2E_NAME").unwrap_or_default(),
            user: std::env::var("KRIPTA_TEST_E2E_USER").unwrap_or_default(),
            password_file: None,
            password: std::env::var("KRIPTA_TEST_E2E_PASSWORD").ok(),
            tls: kripta_escrow::db::DbTls::Require,
            ca_file: None,
        });
        let summary = kripta_escrow::init(&kripta_escrow::InitOptions {
            dir: srv_dir.clone(),
            info_file: srv_dir.join("server-info.json"),
            hosts: vec!["127.0.0.1".into()],
            port,
            organization: "ACME".into(),
            admin_user: "admin".into(),
            admin_password: "Admin-Password-123".into(),
            storage,
        })
        .unwrap();
        let mut srv_cfg = kripta_escrow::load_config(&summary.config_path).unwrap();
        srv_cfg.listen = format!("127.0.0.1:{port}");
        let storage_cfg = srv_cfg.storage();
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = rt.spawn(kripta_escrow::web::serve(srv_cfg, async {
            let _ = stop_rx.await;
        }));
        std::thread::sleep(Duration::from_millis(400));

        // Token creato come farebbe il portale (massimo 1 postazione). Il file usa un nome ("localhost") che non è
        // nel certificato (solo 127.0.0.1), come l'indirizzo esterno di un port forwarding: vale l'impronta.
        let token = "e2e-token-0123456789";
        let db = rt.block_on(Db::connect(storage_cfg.clone())).unwrap();
        rt.block_on(db.create_token("e2e", &kripta_escrow::web::sha256_hex(token.as_bytes()), "admin", 0, 1)).unwrap();
        let pol = kripta_escrow::PolicyCfg {
            policy: kripta_core::policy::Policy { block_new_hid: true, av_action: kripta_core::policy::AvAction::Eject, ..Default::default() },
            issued_unix: 0,
        };
        let toml = kripta_escrow::web::client_config_toml_with_policy("ACME", "localhost", port, &summary.fingerprint, token, &summary.public_key, false, "oggi", &pol);
        let sign_key = std::fs::read_to_string(srv_dir.join("signing.key")).unwrap();
        let pkg = serde_json::to_vec(&kripta_core::provision::sign(&toml, "ACME", 1, sign_key.trim()).unwrap()).unwrap();

        // --- client: importazione (identità della postazione + ruolo aziendale)
        crate::config::install_package(&pkg).unwrap();
        assert!(crate::role::load().unwrap().is_enterprise());
        let cfg = Config::load().unwrap();
        assert!(cfg.is_v2());
        let ident = crate::config::device_identity().unwrap();

        rt.block_on(async {
            assert_eq!(hello(&cfg).await.unwrap().device, "unknown");
            assert_eq!(ensure_enrolled(&cfg).await.unwrap(), "registered");
            assert_eq!(hello(&cfg).await.unwrap().device, "registered");
            // Registrazione ripetuta: idempotente, non consuma il token.
            enroll(&cfg).await.unwrap();

            // Deposito di una chiave sigillata reale.
            let h = kripta_core::VolumeHeader::new_normal(16 * 1024 * 1024, 512, &mut rand::rngs::OsRng).unwrap();
            let vid = uuid::Uuid::new_v4();
            let m = kripta_core::make_recovery_material(&h, vid, 5, Default::default(), kripta_core::profile::Params::STANDARD);
            let secret = kripta_core::escrow::EscrowSecret { version: 1, volume_id: vid, recovery_key: m.key.formatted(), created_unix: 5 };
            let sealed = kripta_core::escrow::seal(&secret, &kripta_core::escrow::parse_public_key(&cfg.server_public_key).unwrap()).unwrap();
            let r = KeyEscrowResult {
                volume_id: vid,
                created_unix: 5,
                sealed,
                device_label: "USB".into(),
                device_model: "Test".into(),
                device_serial: "SN1".into(),
                device_size: 16 << 20,
                personal_key: None,
                escrowed: false,
                escrow_error: String::new(),
                profile: Default::default(),
                auto_unlock: true,
                keyfile: false,
                fido_cleared: 0,
                kit: false,
                kit_error: String::new(),
            };
            submit(&cfg, &build_submission(&r)).await.unwrap();

            // Sblocco automatico online (fase 4): il server apre il blocco sigillato dell'unità.
            let pk = kripta_core::escrow::parse_public_key(&cfg.server_public_key).unwrap();
            let org = kripta_core::orgblock::OrgBlock::seal(
                &kripta_core::orgblock::OrgSecret { version: 1, volume_id: vid, organization: "ACME".into(), password: Some("Password-Casuale-Volume-1".into()), keyfile: Some("a2Y=".into()) },
                &pk,
            )
            .unwrap();
            let a = unlock_query(&cfg, vid, &org.sealed_b64()).await.ok().unwrap();
            assert!(a.company);
            assert_eq!((a.password.as_deref(), a.keyfile.as_deref(), a.cache_days), (Some("Password-Casuale-Volume-1"), Some("a2Y="), 7));
            // Unità sconosciuta al server (nessun deposito): non aziendale, nessuna password, anche se il
            // blocco è sigillato con la chiave pubblica (che chiunque può usare).
            let other = uuid::Uuid::new_v4();
            let forged = kripta_core::orgblock::OrgBlock::seal(
                &kripta_core::orgblock::OrgSecret { version: 1, volume_id: other, organization: "ACME".into(), password: Some("x".into()), keyfile: None },
                &pk,
            )
            .unwrap();
            let a = unlock_query(&cfg, other, &forged.sealed_b64()).await.ok().unwrap();
            assert!(!a.company && a.password.is_none());
            // Blocco di un'altra unità presentato per questo volume: rifiutato.
            assert!(matches!(unlock_query(&cfg, vid, &forged.sealed_b64()).await, Err(QueryError::Rejected { revoked: false, .. })));

            // Criteri: quelli del file di configurazione sono in vigore subito…
            let e = crate::config::effective_policy();
            assert_eq!((e.source.as_str(), e.locked, e.policy.block_new_hid), ("config", true, true));
            // …poi il server distribuisce i propri, firmati (qui: predefiniti, data 0).
            let (signed, _) = fetch_policy(&cfg).await.unwrap();
            let e = crate::config::install_signed_policy(&signed).unwrap();
            assert_eq!(e.source, "enterprise");
            assert!(!e.policy.block_new_hid);
            // Pacchetto alterato: rifiutato.
            let mut bad: serde_json::Value = serde_json::from_str(&signed).unwrap();
            bad["policy"]["av_scan"] = serde_json::Value::Bool(false);
            assert!(crate::config::install_signed_policy(&bad.to_string()).is_err());
            // Firmato da un'altra chiave: rifiutato.
            let (other_sk, _) = kripta_core::provision::generate_signing_keypair();
            let foreign = kripta_core::policy::sign(&Default::default(), "ACME", 99, &other_sk).unwrap();
            assert!(crate::config::install_signed_policy(&serde_json::to_string(&foreign).unwrap()).is_err());
            // Più vecchio di quello installato: rifiutato.
            let newer = kripta_core::policy::sign(&Default::default(), "ACME", 50, sign_key.trim()).unwrap();
            crate::config::install_signed_policy(&serde_json::to_string(&newer).unwrap()).unwrap();
            let older = kripta_core::policy::sign(&Default::default(), "ACME", 40, sign_key.trim()).unwrap();
            assert!(crate::config::install_signed_policy(&serde_json::to_string(&older).unwrap()).is_err());
            // Segnalazione di una minaccia: finisce nel registro di audit del server.
            report(&cfg, "av-detection", "unità USB: 1 minaccia (Eicar-Test-Signature)").await.unwrap();

            // Certificato del server diverso da quello atteso: connessione rifiutata.
            let mut bad = cfg.clone();
            bad.server_cert_sha256 = "AA".repeat(32);
            assert!(format!("{:#}", hello(&bad).await.unwrap_err()).contains("err.srv_pin_mismatch"));
        });

        let rows = rt.block_on(db.search("", 10)).unwrap();
        assert_eq!(rows.len(), 1);
        let dev = rt.block_on(db.device_by_cert(&ident.fingerprint)).unwrap().unwrap();
        assert_eq!(dev.id, ident.device_id.to_string());
        assert_eq!(rt.block_on(db.list_tokens()).unwrap()[0].uses, 1);
        assert!(rt.block_on(db.audit_list(50)).unwrap().iter().any(|a| a.action == "av-detection" && a.detail.contains("Eicar")));
        assert!(rt.block_on(db.audit_list(50)).unwrap().iter().any(|a| a.action == "auto-unlock"));

        // Cache offline: server irraggiungibile → password dalla cache (non scaduta) del servizio.
        let vid2 = uuid::Uuid::new_v4();
        crate::company::remember(&vid2, Some("Password-In-Cache-1"), None, 7);
        let mut offline = cfg.clone();
        offline.server_port = free_port();
        let r = crate::company::resolve(&offline, vid2, None).unwrap();
        assert_eq!((r.company, r.source, r.password.as_deref().map(|p| p.as_str())), (true, "cache", Some("Password-In-Cache-1")));
        assert!(crate::company::resolve(&offline, uuid::Uuid::new_v4(), None).is_err());

        // Backup sigillato dell'archivio e verifica con la chiave privata del server.
        let sk = std::fs::read_to_string(srv_dir.join("private.key")).unwrap();
        let (data, m) = rt.block_on(kripta_escrow::backup::create(&db, &summary.public_key, "ACME")).unwrap();
        assert_eq!(m.tables["escrow"], 1);
        kripta_escrow::backup::open(&data, sk.trim()).unwrap();

        // Revoca: il deposito viene rifiutato con un messaggio specifico.
        rt.block_on(db.revoke_device(&dev.id, "admin")).unwrap();
        // Postazione revocata: lo sblocco è rifiutato e la cache viene cancellata.
        assert!(crate::company::resolve(&cfg, vid2, None).is_err());
        assert!(crate::company::resolve(&offline, vid2, None).is_err());
        rt.block_on(async {
            assert_eq!(hello(&cfg).await.unwrap().device, "revoked");
            let e = format!("{:#}", ensure_enrolled(&cfg).await.unwrap_err());
            assert!(e.contains("err.srv_device_revoked"), "{e}");
        });

        let _ = stop_tx.send(());
        rt.block_on(server).unwrap().unwrap();
        std::env::remove_var("KRIPTA_CONFIG");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn port_override_follows_server() {
        let _l = crate::config::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("kripta-port-{}", uuid::Uuid::new_v4().simple()));
        set_state_dir(dir.clone());
        // STATE_DIR può essere già impostato da un altro test: si usa quello effettivo.
        let cfg: Config = toml::from_str(&format!(
            "server_host = \"srv\"\nserver_port = 443\nserver_cert_sha256 = \"{}\"\nenrollment_token = \"t\"\nserver_public_key = \"x\"\n",
            "AB".repeat(32)
        ))
        .unwrap();
        save_port(&cfg, 8443);
        assert_eq!(saved_port(&cfg), Some(8443));
        assert_eq!(ports(&cfg), vec![Some(8443), None]);
        // Altro server (certificato diverso): l'override non vale.
        let mut other = cfg.clone();
        other.server_cert_sha256 = "CD".repeat(32);
        assert_eq!(saved_port(&other), None);
        // Il server torna alla porta della configurazione: override rimosso.
        save_port(&cfg, 443);
        assert_eq!(saved_port(&cfg), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

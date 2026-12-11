use crate::db::{now, Db};
use crate::Config;
use anyhow::{Context, Result};
use argon2::password_hash::{rand_core::OsRng as PhOsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use kripta_core::escrow::{parse_secret_key, unseal, EscrowSubmission, SecretKey};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroize;
use crate::tls::PeerCert;

const COOKIE: &str = "kripta_session";
const MAX_FAILURES: u32 = 5;
const LOCKOUT_SECS: i64 = 300;

struct Session {
    user: String,
    role: String,
    expires: i64,
}

pub struct AppState {
    cfg: Config,
    db: Db,
    sk: SecretKey,
    /// Chiave pubblica X25519 (base64) da inserire nelle configurazioni client.
    public_key: String,
    /// Token statici della 1.x (`enrollment_token_sha256`): ancora accettati per il deposito.
    token_hashes: Vec<String>,
    tls: Option<TlsAcceptor>,
    /// Impronta SHA-256 del certificato TLS del server (pinning nei client).
    fingerprint: Option<String>,
    /// Chiave Ed25519 (base64) per firmare i file `.kripta-config`.
    signing_key: Option<String>,
    signing_fingerprint: Option<String>,
    sessions: Mutex<HashMap<String, Session>>,
    failures: Mutex<HashMap<String, (u32, i64)>>,
    listeners: tokio::sync::Mutex<Vec<ListenerHandle>>,
    router: OnceLock<Router>,
    /// Configurazione dei backup e degli avvisi (modificabile dalla console).
    backup: tokio::sync::RwLock<(crate::backup::BackupConfig, crate::backup::AlertConfig)>,
    backup_changed: tokio::sync::Notify,
    backup_running: tokio::sync::Mutex<()>,
    next_backup_unix: std::sync::atomic::AtomicI64,
    policy: tokio::sync::RwLock<crate::PolicyCfg>,
    /// Migrazione verso un altro server in corso: modifiche sospese fino alla conferma o alla scadenza.
    migration: Mutex<Option<Migration>>,
    /// Arresto richiesto dal server stesso (dopo una migrazione riuscita).
    stop: tokio::sync::Notify,
    /// Aggiornamenti di Kripta: impostazioni, ultimo controllo, installazione in corso.
    updates: tokio::sync::RwLock<crate::UpdatesCfg>,
    update_check: tokio::sync::RwLock<crate::update::Check>,
    update_busy: tokio::sync::Mutex<()>,
}

struct Migration {
    id: String,
    sha256: String,
    user: String,
    until: i64,
}

/// Modifiche sospese per una migrazione in corso?
fn frozen(st: &AppState) -> bool {
    let mut m = st.migration.lock().unwrap();
    match &*m {
        Some(x) if x.until > now() => true,
        Some(_) => {
            *m = None;
            false
        }
        None => false,
    }
}

fn migrating_err() -> Response {
    err_code(StatusCode::SERVICE_UNAVAILABLE, "server_migrating", "server in migrazione: riprovare tra qualche minuto")
}

type St = State<Arc<AppState>>;

pub fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

pub fn hash_password(pw: &str) -> Result<String> {
    let salt = SaltString::generate(&mut PhOsRng);
    Ok(Argon2::default()
        .hash_password(pw.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("argon2: {e}"))?
        .to_string())
}

fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash).map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok()).unwrap_or(false)
}

/// Confronto a tempo costante.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn client_ip(st: &AppState, headers: &HeaderMap, addr: &SocketAddr) -> String {
    if st.cfg.trust_forwarded_for {
        if let Some(v) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = v.split(',').next() {
                return first.trim().to_string();
            }
        }
    }
    addr.ip().to_string()
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

/// Errore con codice stabile, tradotto dal client nella lingua dell'utente.
fn err_code(code: StatusCode, id: &str, msg: &str) -> Response {
    (code, Json(json!({ "error": msg, "code": id }))).into_response()
}

fn bearer(headers: &HeaderMap) -> &str {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
        .trim()
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    hex::encode(b)
}

/// Listener attivo: indirizzo, segnale di arresto, scadenza (solo porte in dismissione).
struct ListenerHandle {
    addr: String,
    stop: watch::Sender<bool>,
    until_unix: Option<i64>,
}

fn port_of(addr: &str) -> u16 {
    addr.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(0)
}

fn with_port(addr: &str, port: u16) -> String {
    match addr.rsplit_once(':') {
        Some((host, _)) => format!("{host}:{port}"),
        None => format!("0.0.0.0:{port}"),
    }
}

pub async fn serve(cfg: Config, shutdown: impl std::future::Future<Output = ()> + Send + 'static) -> Result<()> {
    // Più librerie usano rustls: si fissa ring come fornitore crittografico del processo.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let sk_b64 = std::fs::read_to_string(&cfg.private_key_file)
        .with_context(|| format!("lettura chiave privata {}", cfg.private_key_file.display()))?;
    let sk = parse_secret_key(&sk_b64)?;
    let public_key = B64.encode(sk.public_key().as_bytes());
    let db = Db::connect(cfg.storage()).await.with_context(|| format!("archivio delle chiavi: {}", cfg.storage().describe()))?;
    let tls = match (&cfg.tls_cert_file, &cfg.tls_key_file) {
        (Some(c), Some(k)) => Some(crate::tls::acceptor(c, k)?),
        _ => {
            tracing::warn!("TLS non configurato: il server accetta solo HTTP (usare un reverse proxy TLS). La registrazione delle postazioni richiede il TLS integrato.");
            None
        }
    };
    let fingerprint = match &cfg.tls_cert_file {
        Some(c) => Some(crate::tls::cert_fingerprint(c)?),
        None => None,
    };
    let signing_key = match &cfg.signing_key_file {
        Some(p) => Some(
            std::fs::read_to_string(p).with_context(|| format!("lettura chiave di firma {}", p.display()))?.trim().to_string(),
        ),
        None => None,
    };
    let signing_fingerprint = signing_key.as_deref().and_then(|k| {
        let mut b = B64.decode(k).ok()?;
        let arr: [u8; 32] = b.as_slice().try_into().ok()?;
        b.zeroize();
        let vk = ed25519_dalek::SigningKey::from_bytes(&arr).verifying_key();
        Some(kripta_core::provision::fingerprint(&B64.encode(vk.to_bytes())))
    });

    let (cfg_backup, cfg_alerts) = (cfg.backup.clone(), cfg.alerts.clone());
    let cfg_policy = cfg.policy.clone();
    let cfg_updates = cfg.updates.clone();
    let state = Arc::new(AppState {
        token_hashes: cfg.enrollment_token_sha256.iter().map(|s| s.to_lowercase()).collect(),
        cfg,
        db,
        sk,
        public_key,
        tls,
        fingerprint,
        signing_key,
        signing_fingerprint,
        sessions: Mutex::new(HashMap::new()),
        failures: Mutex::new(HashMap::new()),
        listeners: tokio::sync::Mutex::new(Vec::new()),
        router: OnceLock::new(),
        backup: tokio::sync::RwLock::new((cfg_backup, cfg_alerts)),
        backup_changed: tokio::sync::Notify::new(),
        backup_running: tokio::sync::Mutex::new(()),
        next_backup_unix: std::sync::atomic::AtomicI64::new(0),
        policy: tokio::sync::RwLock::new(cfg_policy),
        migration: Mutex::new(None),
        stop: tokio::sync::Notify::new(),
        updates: tokio::sync::RwLock::new(cfg_updates),
        update_check: tokio::sync::RwLock::new(Default::default()),
        update_busy: tokio::sync::Mutex::new(()),
    });

    let app = Router::new()
        // API client
        .route("/api/v1/health", get(|| async { Json(json!({"status": "ok"})) }))
        .route("/api/v1/hello", get(hello))
        .route("/api/v1/enroll", post(enroll))
        .route("/api/v1/escrow", post(submit_escrow))
        .route("/api/v1/policy", get(device_policy))
        .route("/api/v1/report", post(device_report))
        .route("/api/v1/unlock", post(device_unlock))
        // Portale Help Desk e amministrazione
        .route("/", get(portal_html))
        .route("/portal.js", get(portal_js))
        .route("/portal.css", get(portal_css))
        .route("/emblem.png", get(emblem))
        .route("/helpdesk/login", post(login))
        .route("/helpdesk/logout", post(logout))
        .route("/helpdesk/api/me", get(me))
        .route("/helpdesk/api/escrows", get(search))
        .route("/helpdesk/api/escrows/{id}/reveal", post(reveal))
        .route("/helpdesk/api/audit", get(audit))
        .route("/helpdesk/api/tokens", get(list_tokens).post(create_token))
        .route("/helpdesk/api/tokens/{id}/revoke", post(revoke_token))
        .route("/helpdesk/api/tokens/{id}/delete", post(delete_token))
        .route("/helpdesk/api/devices", get(list_devices))
        .route("/helpdesk/api/devices/{id}/revoke", post(revoke_device))
        .route("/helpdesk/api/devices/{id}/delete", post(delete_device))
        .route("/helpdesk/api/server", get(server_info))
        .route("/helpdesk/api/server/port", post(change_port))
        .route("/helpdesk/api/backup", get(backup_info))
        .route("/helpdesk/api/backup/config", post(backup_save))
        .route("/helpdesk/api/backup/run", post(backup_run_now))
        .route("/helpdesk/api/backup/test", post(backup_test))
        .route("/helpdesk/api/backup/test-email", post(backup_test_email))
        .route("/helpdesk/api/backup/sshkey", post(backup_sshkey))
        .route("/helpdesk/api/custody", post(custody_export))
        .route("/helpdesk/api/policy", get(policy_get).post(policy_save))
        .route("/helpdesk/api/update", get(update_get))
        .route("/helpdesk/api/update/check", post(update_check_now))
        .route("/helpdesk/api/update/install", post(update_install))
        .route("/helpdesk/api/update/config", post(update_config))
        .route("/helpdesk/api/migrate/export", post(migrate_export))
        .route("/helpdesk/api/migrate/finish", post(migrate_finish))
        .route("/helpdesk/api/migrate/abort", post(migrate_abort))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .layer(axum::middleware::map_response(security_headers))
        .with_state(state.clone());
    let _ = state.router.set(app.clone());

    // Porta principale e porte in dismissione ancora valide.
    let main_addr = state.cfg.listen.clone();
    {
        let mut ls = state.listeners.lock().await;
        ls.push(start_listener(&state, &main_addr, None).await.with_context(|| format!("porta {main_addr} non disponibile"))?);
        for l in &state.cfg.legacy_listen {
            if l.until_unix > now() && l.listen != main_addr {
                match start_listener(&state, &l.listen, Some(l.until_unix)).await {
                    Ok(h) => ls.push(h),
                    Err(e) => tracing::warn!("porta in dismissione {}: {e:#}", l.listen),
                }
            }
        }
    }
    persist_network(&state).await;
    tokio::spawn(janitor(state.clone()));
    tokio::spawn(backup_scheduler(state.clone()));
    tokio::spawn(update_scheduler(state.clone()));

    tokio::select! {
        _ = shutdown => {}
        _ = state.stop.notified() => {}
    }
    for l in state.listeners.lock().await.iter() {
        let _ = l.stop.send(true);
    }
    tracing::info!("Kripta Server arrestato");
    Ok(())
}

async fn start_listener(st: &Arc<AppState>, addr: &str, until_unix: Option<i64>) -> Result<ListenerHandle> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let (tx, rx) = watch::channel(false);
    let app = st.router.get().expect("router").clone();
    tokio::spawn(crate::tls::run_listener(listener, st.tls.clone(), app, rx));
    let proto = if st.tls.is_some() { "https" } else { "http" };
    match until_unix {
        None => tracing::info!("Kripta Server in ascolto su {proto}://{addr}"),
        Some(u) => tracing::info!("porta in dismissione {proto}://{addr} attiva fino a {u}"),
    }
    Ok(ListenerHandle { addr: addr.to_string(), stop: tx, until_unix })
}

/// Chiude le porte in dismissione scadute.
async fn janitor(st: Arc<AppState>) {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        let mut closed = vec![];
        {
            let mut ls = st.listeners.lock().await;
            ls.retain(|l| match l.until_unix {
                Some(u) if u <= now() => {
                    let _ = l.stop.send(true);
                    closed.push(l.addr.clone());
                    false
                }
                _ => true,
            });
        }
        if !closed.is_empty() {
            for a in &closed {
                tracing::info!("porta in dismissione chiusa: {a}");
                crate::service::close_firewall(port_of(a));
                let _ = st.db.audit("server", "port-closed", a, "fine del periodo di transizione", "").await;
            }
            persist_network(&st).await;
        }
    }
}

/// Salva porte attive nella configurazione e aggiorna il file informativo pubblico.
async fn persist_network(st: &AppState) {
    let ls = st.listeners.lock().await;
    let main = ls.iter().find(|l| l.until_unix.is_none()).map(|l| l.addr.clone()).unwrap_or_default();
    let legacy: Vec<(String, i64)> = ls.iter().filter_map(|l| l.until_unix.map(|u| (l.addr.clone(), u))).collect();
    drop(ls);
    if let Err(e) = crate::save_network(&st.cfg.path, &main, &legacy) {
        tracing::warn!("aggiornamento configurazione: {e:#}");
    }
    if let Some(info) = &st.cfg.info_file {
        let v = json!({
            "organization": st.cfg.organization,
            "public_host": st.cfg.public_host,
            "listen": main,
            "port": port_of(&main),
            "legacy": legacy.iter().map(|(a, u)| json!({"listen": a, "port": port_of(a), "until_unix": u})).collect::<Vec<_>>(),
            "tls": st.tls.is_some(),
            "fingerprint": st.fingerprint,
            "signing_fingerprint": st.signing_fingerprint,
            "public_key": st.public_key,
            "config_path": st.cfg.path,
            "storage": st.db.cfg.describe(),
            "backup": backup_status(st).await,
            "updated_unix": now(),
        });
        if let Err(e) = crate::write_public(info, &serde_json::to_vec_pretty(&v).unwrap_or_default()) {
            tracing::warn!("file informativo {}: {e:#}", info.display());
        }
    }
}

async fn main_port(st: &AppState) -> u16 {
    st.listeners.lock().await.iter().find(|l| l.until_unix.is_none()).map(|l| port_of(&l.addr)).unwrap_or(0)
}

async fn security_headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'"),
    );
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

// ---------------------------------------------------------------- API client

/// Saluto del client: porta attuale (migrazione della porta) e stato della postazione.
async fn hello(State(st): St, Extension(peer): Extension<PeerCert>) -> Response {
    let device = match &peer.0 {
        None => "no-cert",
        Some(fp) => match st.db.device_by_cert(fp).await {
            Ok(Some(d)) if d.revoked => "revoked",
            Ok(Some(_)) => "registered",
            _ => "unknown",
        },
    };
    Json(json!({
        "status": "ok",
        "port": main_port(&st).await,
        "organization": st.cfg.organization,
        "device": device,
        "server_version": env!("CARGO_PKG_VERSION"),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct EnrollReq {
    device_id: uuid::Uuid,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    app_version: String,
}

fn clip(s: &str, n: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(n).collect()
}

/// Registrazione di una postazione: token del file di configurazione + certificato TLS della postazione.
async fn enroll(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(peer): Extension<PeerCert>,
    headers: HeaderMap,
    Json(req): Json<EnrollReq>,
) -> Response {
    use crate::db::EnrollOutcome::*;
    if frozen(&st) {
        return migrating_err();
    }
    let ip = client_ip(&st, &headers, &addr);
    let Some(fp) = peer.0 else {
        return err_code(StatusCode::BAD_REQUEST, "no_client_cert", "certificato della postazione mancante");
    };
    let token = bearer(&headers);
    if token.is_empty() {
        return err_code(StatusCode::UNAUTHORIZED, "token_invalid", "token di registrazione mancante");
    }
    let id = req.device_id.to_string();
    let (hostname, os, username, app_version) =
        (clip(&req.hostname, 128), clip(&req.os, 32), clip(&req.username, 128), clip(&req.app_version, 32));
    let d = crate::db::NewDevice {
        id: &id,
        cert_sha256: &fp,
        hostname: &hostname,
        os: &os,
        username: &username,
        app_version: &app_version,
        ip: &ip,
    };
    let (outcome, token_id) = match st.db.enroll(&sha256_hex(token.as_bytes()), &d).await {
        Ok(o) => o,
        Err(e) => {
            tracing::error!("db: {e}");
            return err(StatusCode::INTERNAL_SERVER_ERROR, "errore di archiviazione");
        }
    };
    let detail = format!("{username}@{hostname} ({os}) token={token_id}");
    let (code, status, id_code, msg) = match outcome {
        Enrolled => (StatusCode::CREATED, "enrolled", "", ""),
        AlreadyEnrolled => (StatusCode::OK, "already-enrolled", "", ""),
        TokenInvalid => (StatusCode::UNAUTHORIZED, "", "token_invalid", "token di registrazione non valido o revocato"),
        TokenExpired => (StatusCode::UNAUTHORIZED, "", "token_expired", "token di registrazione scaduto"),
        TokenExhausted => (StatusCode::FORBIDDEN, "", "token_exhausted", "token di registrazione esaurito"),
        DeviceRevoked => (StatusCode::FORBIDDEN, "", "device_revoked", "postazione revocata dall'amministratore"),
        Conflict => (StatusCode::CONFLICT, "", "device_conflict", "ID postazione già registrato con un altro certificato"),
    };
    if status.is_empty() {
        let _ = st.db.audit("client", "enroll-rejected", &id, &format!("{detail} {id_code}"), &ip).await;
        return err_code(code, id_code, msg);
    }
    if outcome == Enrolled {
        let _ = st.db.audit("client", "device-enrolled", &id, &detail, &ip).await;
        tracing::info!(device = %id, "postazione registrata");
    }
    (code, Json(json!({ "device_id": id, "status": status }))).into_response()
}

async fn submit_escrow(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(peer): Extension<PeerCert>,
    headers: HeaderMap,
    Json(sub): Json<EscrowSubmission>,
) -> Response {
    if frozen(&st) {
        return migrating_err();
    }
    let ip = client_ip(&st, &headers, &addr);
    let vol = sub.metadata.volume_id.to_string();
    // 1) Postazione registrata, riconosciuta dal certificato TLS.
    let mut device_id = None;
    if let Some(fp) = &peer.0 {
        match st.db.device_by_cert(fp).await {
            Ok(Some(d)) if d.revoked => {
                let _ = st.db.audit("client", "escrow-rejected", &vol, &format!("postazione revocata {}", d.id), &ip).await;
                return err_code(StatusCode::FORBIDDEN, "device_revoked", "postazione revocata dall'amministratore");
            }
            Ok(Some(d)) => {
                let _ = st.db.touch_device(&d.id, &ip, client_version(&headers).as_deref()).await;
                device_id = Some(d.id);
            }
            _ => {}
        }
    }
    // 2) Compatibilità 1.x: token statico della configurazione del server.
    if device_id.is_none() {
        let th = sha256_hex(bearer(&headers).as_bytes());
        let legacy_ok = !bearer(&headers).is_empty() && st.token_hashes.iter().any(|h| ct_eq(h.as_bytes(), th.as_bytes()));
        if !legacy_ok {
            let _ = st.db.audit("client", "escrow-rejected", &vol, "postazione non registrata", &ip).await;
            return err_code(StatusCode::UNAUTHORIZED, "device_unknown", "postazione non registrata");
        }
    }
    // Verifica di integrità: il contenuto sigillato deve corrispondere ai metadati.
    match unseal(&sub.sealed, &st.sk) {
        Ok(secret) if secret.volume_id == sub.metadata.volume_id
            && kripta_core::RecoveryKey::parse(&secret.recovery_key).is_some() => {}
        _ => {
            let _ = st.db.audit("client", "escrow-rejected", &vol, "contenuto non valido", &ip).await;
            return err(StatusCode::BAD_REQUEST, "contenuto sigillato non valido");
        }
    }
    let dev = device_id.unwrap_or_default();
    match st.db.insert_escrow(&sub.metadata, &sub.sealed, &ip, &dev).await {
        Ok(id) => {
            let detail = format!("{}@{} {} device={dev}", sub.metadata.username, sub.metadata.hostname, sub.metadata.device_label);
            let _ = st.db.audit("client", "escrow-stored", &vol, &detail, &ip).await;
            tracing::info!(volume = %vol, "chiave di ripristino archiviata");
            (StatusCode::CREATED, Json(json!({ "receipt": id }))).into_response()
        }
        Err(e) => {
            tracing::error!("db: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "errore di archiviazione")
        }
    }
}

// ---------------------------------------------------------------- Portale

async fn portal_html() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], include_str!("../portal/index.html"))
}
async fn portal_js() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/javascript; charset=utf-8")], include_str!("../portal/portal.js"))
}
async fn portal_css() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], include_str!("../portal/portal.css"))
}
async fn emblem() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/png")], &include_bytes!("../../../app/ui/assets/emblem.png")[..])
}

/// Token di sessione dal cookie. In HTTP/2 il browser può inviare ogni cookie in un'intestazione
/// `cookie` separata (RFC 9113 §8.2.3): vanno lette tutte, non solo la prima, altrimenti un cookie
/// di un altro servizio sullo stesso indirizzo (i cookie non distinguono le porte) nasconde quello
/// della sessione e la console torna subito alla pagina di accesso.
fn cookie_token(headers: &HeaderMap) -> Option<String> {
    let prefix = format!("{COOKIE}=");
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|raw| raw.split(';'))
        .find_map(|p| p.trim().strip_prefix(&prefix).filter(|t| !t.is_empty()).map(str::to_string))
}

/// Verifica sessione e (per le richieste che modificano stato) l'header anti-CSRF.
fn auth(st: &AppState, headers: &HeaderMap, mutating: bool) -> Result<(String, String), Response> {
    if mutating && frozen(st) {
        return Err(migrating_err());
    }
    auth_any(st, headers, mutating)
}

/// Come [`auth`], ma valida anche durante una migrazione (comandi della migrazione stessa).
fn auth_any(st: &AppState, headers: &HeaderMap, mutating: bool) -> Result<(String, String), Response> {
    if mutating && headers.get("x-kripta-portal").map(|v| v.as_bytes()) != Some(b"1") {
        return Err(err(StatusCode::FORBIDDEN, "richiesta non consentita"));
    }
    let token = cookie_token(headers).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "accesso richiesto"))?;
    let mut sessions = st.sessions.lock().unwrap();
    let t = now();
    sessions.retain(|_, s| s.expires > t);
    match sessions.get_mut(&token) {
        Some(s) => {
            s.expires = t + st.cfg.session_minutes as i64 * 60; // scadenza scorrevole
            Ok((s.user.clone(), s.role.clone()))
        }
        None => Err(err(StatusCode::UNAUTHORIZED, "sessione scaduta")),
    }
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

async fn login(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> Response {
    let ip = client_ip(&st, &headers, &addr);
    if headers.get("x-kripta-portal").map(|v| v.as_bytes()) != Some(b"1") {
        return err(StatusCode::FORBIDDEN, "richiesta non consentita");
    }
    let key = req.username.to_lowercase();
    {
        let f = st.failures.lock().unwrap();
        if let Some((n, since)) = f.get(&key) {
            if *n >= MAX_FAILURES && now() - since < LOCKOUT_SECS {
                return err(StatusCode::TOO_MANY_REQUESTS, "troppi tentativi: riprovare tra qualche minuto");
            }
        }
    }
    let user = st.db.get_user(&req.username).await.ok().flatten();
    let ok = match &user {
        Some(u) => verify_password(&req.password, &u.pw_hash),
        None => {
            // Tempo di risposta uniforme anche per utenti inesistenti.
            let _ = verify_password(&req.password, "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
            false
        }
    };
    if !ok {
        {
            let mut f = st.failures.lock().unwrap();
            let e = f.entry(key).or_insert((0, now()));
            if now() - e.1 >= LOCKOUT_SECS {
                *e = (0, now());
            }
            e.0 += 1;
        }
        let _ = st.db.audit(&req.username, "login-failed", "", "", &ip).await;
        return err(StatusCode::UNAUTHORIZED, "credenziali non valide");
    }
    let u = user.unwrap();
    st.failures.lock().unwrap().remove(&key);
    let mut b = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    let token = hex::encode(b);
    st.sessions.lock().unwrap().insert(
        token.clone(),
        Session { user: u.username.clone(), role: u.role.clone(), expires: now() + st.cfg.session_minutes as i64 * 60 },
    );
    let _ = st.db.audit(&u.username, "login", "", "", &ip).await;
    let secure = if st.cfg.secure_cookies { "; Secure" } else { "" };
    let cookie = format!("{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/{secure}");
    ([(header::SET_COOKIE, cookie)], Json(json!({ "user": u.username, "role": u.role }))).into_response()
}

async fn logout(State(st): St, headers: HeaderMap) -> Response {
    if let Some(t) = cookie_token(&headers) {
        let removed = st.sessions.lock().unwrap().remove(&t);
        if let Some(s) = removed {
            let _ = st.db.audit(&s.user, "logout", "", "", "").await;
        }
    }
    let cookie = format!("{COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
    ([(header::SET_COOKIE, cookie)], Json(json!({}))).into_response()
}

async fn me(State(st): St, headers: HeaderMap) -> Response {
    match auth(&st, &headers, false) {
        Ok((user, role)) => Json(json!({ "user": user, "role": role })).into_response(),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct SearchQ {
    #[serde(default)]
    q: String,
}

async fn search(State(st): St, headers: HeaderMap, Query(q): Query<SearchQ>) -> Response {
    if let Err(r) = auth(&st, &headers, false) {
        return r;
    }
    match st.db.search(q.q.trim(), 200).await {
        Ok(rows) => Json(rows).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "errore di ricerca"),
    }
}

#[derive(Deserialize)]
struct RevealReq {
    reason: String,
    #[serde(default)]
    ticket: String,
}

async fn reveal(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<RevealReq>,
) -> Response {
    let (user, _) = match auth(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let ip = client_ip(&st, &headers, &addr);
    if req.reason.trim().len() < 5 {
        return err(StatusCode::BAD_REQUEST, "indicare una motivazione");
    }
    let Some((volume_id, sealed)) = st.db.get_sealed(id).await.ok().flatten() else {
        return err(StatusCode::NOT_FOUND, "record non trovato");
    };
    let secret = match unseal(&sealed, &st.sk) {
        Ok(s) if s.volume_id.to_string() == volume_id => s,
        _ => {
            let _ = st.db.audit(&user, "reveal-failed", &volume_id, "integrità", &ip).await;
            return err(StatusCode::INTERNAL_SERVER_ERROR, "record non decifrabile");
        }
    };
    let detail = format!("ticket={} motivo={}", req.ticket.trim(), req.reason.trim());
    if st.db.audit(&user, "reveal", &volume_id, &detail, &ip).await.is_err() {
        // Nessuna chiave senza traccia di audit.
        return err(StatusCode::INTERNAL_SERVER_ERROR, "impossibile registrare l'audit");
    }
    tracing::warn!(%user, volume = %volume_id, "chiave di ripristino visualizzata");
    Json(json!({ "volume_id": volume_id, "recovery_key": secret.recovery_key })).into_response()
}

async fn audit(State(st): St, headers: HeaderMap) -> Response {
    match auth(&st, &headers, false) {
        Ok((_, role)) if role == "admin" => match st.db.audit_list(500).await {
            Ok(rows) => Json(rows).into_response(),
            Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "errore"),
        },
        Ok(_) => err(StatusCode::FORBIDDEN, "riservato agli amministratori"),
        Err(r) => r,
    }
}

// ---------------------------------------------------------------- Amministrazione: token, postazioni, porta

fn require_admin(st: &AppState, headers: &HeaderMap, mutating: bool) -> Result<String, Response> {
    match auth(st, headers, mutating) {
        Ok((user, role)) if role == "admin" => Ok(user),
        Ok(_) => Err(err(StatusCode::FORBIDDEN, "riservato agli amministratori")),
        Err(r) => Err(r),
    }
}

async fn list_tokens(State(st): St, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&st, &headers, false) {
        return r;
    }
    match st.db.list_tokens().await {
        Ok(rows) => Json(rows).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "errore"),
    }
}

#[derive(Deserialize)]
struct CreateTokenReq {
    name: String,
    #[serde(default)]
    expires_days: u32,
    #[serde(default)]
    max_uses: u32,
    #[serde(default = "yes")]
    full_wipe: bool,
    /// Nome DNS o indirizzo IP da scrivere nel file (es. l'indirizzo esterno del port forwarding).
    /// Vuoto = `public_host` della configurazione del server.
    #[serde(default)]
    host: String,
}
fn yes() -> bool {
    true
}

/// Testo TOML della configurazione client (formato 2).
pub fn client_config_toml_with_policy(
    organization: &str,
    host: &str,
    port: u16,
    fingerprint: &str,
    token: &str,
    public_key: &str,
    full_wipe: bool,
    issued: &str,
    policy: &crate::PolicyCfg,
) -> String {
    let mut t = client_config_toml(organization, host, port, fingerprint, token, public_key, full_wipe, issued);
    t.push_str("\n# Criteri di protezione USB decisi dall'amministrazione (aggiornati poi dal server).\n[policy]\n");
    t.push_str(&toml::to_string(policy).unwrap_or_default());
    t
}

pub fn client_config_toml(
    organization: &str,
    host: &str,
    port: u16,
    fingerprint: &str,
    token: &str,
    public_key: &str,
    full_wipe: bool,
    issued: &str,
) -> String {
    let q = |s: &str| toml::Value::String(s.to_string()).to_string();
    format!(
        "# Kripta — configurazione aziendale generata dal server il {issued}\n\
         format_version = 2\n\
         organization = {}\n\
         server_host = {}\n\
         server_port = {port}\n\
         server_cert_sha256 = {}\n\
         enrollment_token = {}\n\
         server_public_key = {}\n\
         full_wipe = {full_wipe}\n",
        q(organization),
        q(host),
        q(fingerprint),
        q(token),
        q(public_key)
    )
}

fn safe_filename(s: &str) -> String {
    let f: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).collect();
    f.trim_matches('-').chars().take(48).collect()
}

/// Crea un token e restituisce subito il file `.kripta-config` firmato che lo contiene.
/// Il token in chiaro non viene salvato: il file va scaricato in questo momento.
async fn create_token(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreateTokenReq>,
) -> Response {
    let user = match require_admin(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let ip = client_ip(&st, &headers, &addr);
    let name = clip(req.name.trim(), 80);
    if name.len() < 2 {
        return err(StatusCode::BAD_REQUEST, "indicare un nome per il token (es. reparto o sede)");
    }
    let (Some(sk), Some(fp)) = (&st.signing_key, &st.fingerprint) else {
        return err(StatusCode::BAD_REQUEST, "server senza chiave di firma o senza TLS integrato: eseguire la configurazione iniziale (init)");
    };
    let host = match client_host(&req.host, &st.cfg.public_host) {
        Ok(h) => h,
        Err(m) => return err(StatusCode::BAD_REQUEST, m),
    };
    let port = main_port(&st).await;
    let token = random_hex(32);
    let expires = if req.expires_days == 0 { 0 } else { now() + req.expires_days as i64 * 86_400 };
    let id = match st.db.create_token(&name, &sha256_hex(token.as_bytes()), &user, expires, req.max_uses as i64).await {
        Ok(id) => id,
        Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "errore di archiviazione"),
    };
    let issued = now();
    let policy = st.policy.read().await.clone();
    let toml_text = client_config_toml_with_policy(
        &st.cfg.organization,
        &host,
        port,
        fp,
        &token,
        &st.public_key,
        req.full_wipe,
        &crate::fmt_date(issued),
        &policy,
    );
    let pkg = match kripta_core::provision::sign(&toml_text, &st.cfg.organization, issued as u64, sk) {
        Ok(p) => p,
        Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "chiave di firma non valida"),
    };
    let detail = format!(
        "server={}:{port} scadenza={} utilizzi={}",
        if host.contains(':') { format!("[{host}]") } else { host.clone() },
        if expires == 0 { "mai".into() } else { crate::fmt_date(expires) },
        req.max_uses
    );
    let _ = st.db.audit(&user, "token-created", &format!("#{id} {name}"), &detail, &ip).await;
    let org = if st.cfg.organization.is_empty() { "kripta".to_string() } else { safe_filename(&st.cfg.organization) };
    Json(json!({
        "id": id,
        "filename": format!("{org}-{}.kripta-config", safe_filename(&name)),
        "package": serde_json::to_string_pretty(&pkg).unwrap_or_default(),
        "signer_fingerprint": pkg.fingerprint(),
        "host": host,
        "port": port,
    }))
    .into_response()
}

/// Indirizzo da scrivere nel file di configurazione: quello indicato dall'amministratore oppure
/// `public_host`. Accetta un nome DNS, un indirizzo IPv4 o IPv6 (senza schema né porta).
fn client_host(requested: &str, public_host: &str) -> Result<String, &'static str> {
    let h = requested.trim();
    let h = if h.is_empty() { public_host.trim() } else { h };
    // Indirizzo web incollato dal browser: si toglie lo schema e la barra finale.
    let h = h.strip_prefix("https://").or_else(|| h.strip_prefix("HTTPS://")).unwrap_or(h).trim_end_matches('/');
    if h.is_empty() {
        return Err("indicare l'indirizzo del server per le postazioni (nome DNS o indirizzo IP)");
    }
    if h.contains("://") || h.contains('/') {
        return Err("indicare solo il nome o l'indirizzo del server (es. kripta.azienda.it), senza percorso");
    }
    let bare = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(h);
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return Ok(ip.to_string());
    }
    if h.contains(':') {
        return Err("indicare l'indirizzo senza porta: la porta è quella del server (scheda Server)");
    }
    let name = h.trim_end_matches('.').to_ascii_lowercase();
    let label_ok = |l: &str| {
        !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if name.len() > 253 || !name.split('.').all(label_ok) {
        return Err("nome del server non valido: usare lettere, cifre, trattini e punti (es. kripta.azienda.it) oppure un indirizzo IP");
    }
    Ok(name)
}

async fn revoke_token(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let user = match require_admin(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match st.db.revoke_token(id).await {
        Ok(Some(name)) => {
            let _ = st.db.audit(&user, "token-revoked", &format!("#{id} {name}"), "", &client_ip(&st, &headers, &addr)).await;
            Json(json!({})).into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "token non trovato"),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "errore"),
    }
}

async fn delete_token(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let user = match require_admin(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match st.db.delete_token(id).await {
        Ok(Some(name)) => {
            let _ = st.db.audit(&user, "token-deleted", &format!("#{id} {name}"), "", &client_ip(&st, &headers, &addr)).await;
            Json(json!({})).into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "token non trovato"),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "errore"),
    }
}

async fn delete_device(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let user = match require_admin(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match st.db.delete_device(&id).await {
        Ok(Some(host)) => {
            let _ = st.db.audit(&user, "device-deleted", &id, &host, &client_ip(&st, &headers, &addr)).await;
            Json(json!({})).into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "postazione non trovata"),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "errore"),
    }
}

async fn list_devices(State(st): St, headers: HeaderMap, Query(q): Query<SearchQ>) -> Response {
    if let Err(r) = auth(&st, &headers, false) {
        return r;
    }
    match st.db.list_devices(q.q.trim()).await {
        Ok(rows) => Json(rows).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "errore"),
    }
}

async fn revoke_device(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let user = match require_admin(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match st.db.revoke_device(&id, &user).await {
        Ok(Some(host)) => {
            let _ = st.db.audit(&user, "device-revoked", &id, &host, &client_ip(&st, &headers, &addr)).await;
            Json(json!({})).into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "postazione non trovata"),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "errore"),
    }
}

async fn server_info(State(st): St, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&st, &headers, false) {
        return r;
    }
    let ls = st.listeners.lock().await;
    let main = ls.iter().find(|l| l.until_unix.is_none()).map(|l| l.addr.clone()).unwrap_or_default();
    let legacy: Vec<_> =
        ls.iter().filter_map(|l| l.until_unix.map(|u| json!({"listen": l.addr, "port": port_of(&l.addr), "until_unix": u}))).collect();
    Json(json!({
        "organization": st.cfg.organization,
        "public_host": st.cfg.public_host,
        "listen": main,
        "port": port_of(&main),
        "legacy": legacy,
        "tls": st.tls.is_some(),
        "fingerprint": st.fingerprint,
        "signing_fingerprint": st.signing_fingerprint,
        "can_issue_config": st.signing_key.is_some() && st.fingerprint.is_some() && !st.cfg.public_host.trim().is_empty(),
        "migrating": frozen(&st),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct PortReq {
    port: u16,
    #[serde(default = "thirty")]
    transition_days: u32,
}
fn thirty() -> u32 {
    30
}

/// Cambio della porta senza riavvio: la nuova porta si apre subito, la vecchia resta attiva per il
/// periodo di transizione (i client la usano per scoprire la nuova porta) e poi si chiude.
async fn change_port(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<PortReq>,
) -> Response {
    let user = match require_admin(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let ip = client_ip(&st, &headers, &addr);
    if req.port == 0 {
        return err(StatusCode::BAD_REQUEST, "porta non valida");
    }
    if req.transition_days > 365 {
        return err(StatusCode::BAD_REQUEST, "periodo di transizione massimo: 365 giorni");
    }
    let mut ls = st.listeners.lock().await;
    let Some(main_idx) = ls.iter().position(|l| l.until_unix.is_none()) else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "nessuna porta principale attiva");
    };
    let old = ls[main_idx].addr.clone();
    if port_of(&old) == req.port {
        return err(StatusCode::BAD_REQUEST, "è già la porta in uso");
    }
    let new_addr = with_port(&old, req.port);
    // Se la nuova porta era una porta in dismissione, torna principale.
    if let Some(i) = ls.iter().position(|l| l.addr == new_addr) {
        ls[i].until_unix = None;
    } else {
        match start_listener(&st, &new_addr, None).await {
            Ok(h) => ls.push(h),
            Err(e) => {
                return err(StatusCode::CONFLICT, &format!("impossibile aprire la porta {}: {e} (è usata da un altro servizio?)", req.port));
            }
        }
    }
    let until = now() + req.transition_days as i64 * 86_400;
    if req.transition_days == 0 {
        let _ = ls[main_idx].stop.send(true);
        ls.remove(main_idx);
    } else {
        ls[main_idx].until_unix = Some(until);
    }
    drop(ls);
    crate::service::open_firewall(req.port);
    if req.transition_days == 0 {
        crate::service::close_firewall(port_of(&old));
    }
    persist_network(&st).await;
    let detail = format!("{} → {} transizione={} giorni", port_of(&old), req.port, req.transition_days);
    let _ = st.db.audit(&user, "port-changed", &new_addr, &detail, &ip).await;
    tracing::warn!("porta cambiata: {detail}");
    Json(json!({ "port": req.port, "legacy_until_unix": if req.transition_days == 0 { 0 } else { until } })).into_response()
}

// ---------------------------------------------------------------- Backup

use crate::backup::{AlertConfig, BackupConfig};
use std::sync::atomic::Ordering;

/// Stato sintetico dei backup (file informativo, app, console).
async fn backup_status(st: &AppState) -> serde_json::Value {
    let (b, _) = st.backup.read().await.clone();
    let runs = st.db.backup_runs(30).await.unwrap_or_default();
    let last_ok = runs.iter().find(|r| r.ok).map(|r| r.finished_unix).unwrap_or(0);
    let last = runs.first();
    json!({
        "enabled": b.enabled,
        "destination": b.describe(),
        "same_disk": b.same_disk(),
        "last_ok_unix": last_ok,
        "last_unix": last.map(|r| r.started_unix).unwrap_or(0),
        "last_error": last.filter(|r| !r.ok).map(|r| r.error.clone()).unwrap_or_default(),
        "next_unix": st.next_backup_unix.load(Ordering::Relaxed),
    })
}

fn private_b64(st: &AppState) -> zeroize::Zeroizing<String> {
    zeroize::Zeroizing::new(B64.encode(st.sk.to_bytes()))
}

/// Esegue un backup con la configurazione attuale (uno alla volta).
async fn run_backup(st: &Arc<AppState>, trigger: &str) -> Result<crate::backup::RunResult> {
    let _g = st.backup_running.lock().await;
    let (b, a) = st.backup.read().await.clone();
    let mut c = st.cfg.clone();
    c.backup = b;
    c.alerts = a;
    let r = crate::backup::run(&st.db, &c, &st.public_key, &private_b64(st), trigger).await;
    persist_network(st).await;
    r
}

/// Backup giornaliero all'orario configurato; dopo un errore riprova ogni ora (fino a 3 volte).
async fn backup_scheduler(st: Arc<AppState>) {
    let mut failures = 0u32;
    loop {
        let (b, _) = st.backup.read().await.clone();
        let wait = if !b.enabled {
            st.next_backup_unix.store(0, Ordering::Relaxed);
            24 * 3600
        } else if (1..=3).contains(&failures) {
            3600
        } else {
            b.hhmm().map(|(h, m)| crate::backup::secs_until(h, m)).unwrap_or(3600)
        };
        if b.enabled {
            st.next_backup_unix.store(now() + wait as i64, Ordering::Relaxed);
        }
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(wait)) => {}
            _ = st.backup_changed.notified() => { failures = 0; continue; }
        }
        if !st.backup.read().await.0.enabled {
            continue;
        }
        let trigger = if failures == 0 { "pianificato".to_string() } else { format!("nuovo tentativo {failures}") };
        failures = match run_backup(&st, &trigger).await {
            Ok(_) => 0,
            Err(_) if failures >= 3 => 0,
            Err(_) => failures + 1,
        };
    }
}

/// Configurazione per la console: i segreti non vengono restituiti, solo se sono impostati.
async fn backup_info(State(st): St, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&st, &headers, false) {
        return r;
    }
    let (mut b, mut a) = st.backup.read().await.clone();
    let has_s3_secret = !b.s3.secret_key.is_empty();
    let has_smtp_password = !a.password.is_empty();
    b.s3.secret_key.clear();
    a.password.clear();
    let ssh_public_key = std::fs::read_to_string(format!("{}.pub", b.sftp.key_file.display())).unwrap_or_default().trim().to_string();
    Json(json!({
        "backup": b,
        "alerts": a,
        "has_s3_secret": has_s3_secret,
        "has_smtp_password": has_smtp_password,
        "ssh_public_key": ssh_public_key,
        "status": backup_status(&st).await,
        "storage": st.db.cfg.describe(),
        "storage_kind": st.db.cfg.kind,
        "runs": st.db.backup_runs(30).await.unwrap_or_default(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct BackupReq {
    backup: BackupConfig,
    alerts: AlertConfig,
}

/// Unisce la configurazione inviata con i segreti già salvati (campo vuoto = invariato).
async fn merged(st: &AppState, req: BackupReq) -> Result<(BackupConfig, AlertConfig), Response> {
    let (cur_b, cur_a) = st.backup.read().await.clone();
    let (mut b, mut a) = (req.backup, req.alerts);
    if b.s3.secret_key.is_empty() {
        b.s3.secret_key = cur_b.s3.secret_key;
    }
    if a.password.is_empty() {
        a.password = cur_a.password;
    }
    a.to = a.to.iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
    b.resolve(&st.cfg.dir());
    if let Err(e) = b.hhmm() {
        return Err(err(StatusCode::BAD_REQUEST, &format!("{e}")));
    }
    if b.keep_daily == 0 {
        return Err(err(StatusCode::BAD_REQUEST, "conservare almeno un backup giornaliero"));
    }
    Ok((b, a))
}

async fn backup_save(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<BackupReq>,
) -> Response {
    let user = match require_admin(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let (b, a) = match merged(&st, req).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Err(e) = crate::save_backup(&st.cfg.path, &b, &a) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, &format!("salvataggio della configurazione: {e:#}"));
    }
    *st.backup.write().await = (b.clone(), a);
    st.backup_changed.notify_one();
    let _ = st.db.audit(&user, "backup-config", &b.describe(), &format!("attivo={} ore {}", b.enabled, b.time), &client_ip(&st, &headers, &addr)).await;
    persist_network(&st).await;
    Json(json!({ "status": backup_status(&st).await })).into_response()
}

async fn backup_run_now(State(st): St, ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let user = match require_admin(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let _ = st.db.audit(&user, "backup-requested", "", "", &client_ip(&st, &headers, &addr)).await;
    match run_backup(&st, &format!("manuale ({user})")).await {
        Ok(r) => Json(json!({ "file": r.file, "size": r.size, "records": r.records, "deleted": r.deleted })).into_response(),
        Err(e) => err(StatusCode::BAD_GATEWAY, &format!("{e:#}")),
    }
}

async fn backup_test(State(st): St, headers: HeaderMap, Json(req): Json<BackupReq>) -> Response {
    if let Err(r) = require_admin(&st, &headers, true) {
        return r;
    }
    let (b, _) = match merged(&st, req).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match crate::backup::test_destination(&b).await {
        Ok(msg) => Json(json!({ "message": msg })).into_response(),
        Err(e) => err(StatusCode::BAD_GATEWAY, &format!("{e:#}")),
    }
}

async fn backup_test_email(State(st): St, headers: HeaderMap, Json(req): Json<BackupReq>) -> Response {
    let user = match require_admin(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let (_, a) = match merged(&st, req).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let body = format!(
        "Email di prova inviata da Kripta Server ({}) su richiesta di {user}.\nGli avvisi sui backup arriveranno a questo indirizzo.\n",
        st.cfg.organization
    );
    match crate::backup::send_mail(&a, "[Kripta] Email di prova", &body).await {
        Ok(()) => Json(json!({ "message": format!("email inviata a {}", a.to.join(", ")) })).into_response(),
        Err(e) => err(StatusCode::BAD_GATEWAY, &format!("{e:#}")),
    }
}

async fn backup_sshkey(State(st): St, ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let user = match require_admin(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let (b, _) = st.backup.read().await.clone();
    let comment = format!("kripta-backup@{}", if st.cfg.public_host.is_empty() { "server" } else { st.cfg.public_host.as_str() });
    let r = tokio::task::spawn_blocking(move || crate::backup::sftp::keygen(&b, &comment)).await;
    match r {
        Ok(Ok(pk)) => {
            let _ = st.db.audit(&user, "backup-sshkey", "", "", &client_ip(&st, &headers, &addr)).await;
            Json(json!({ "public_key": pk })).into_response()
        }
        Ok(Err(e)) => err(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "errore interno"),
    }
}

// ---------------------------------------------------------------- Custodia della chiave privata

#[derive(Deserialize)]
struct CustodyReq {
    password: String,
    #[serde(default = "two")]
    threshold: u8,
    #[serde(default = "three")]
    shares: u8,
}
fn two() -> u8 {
    2
}
fn three() -> u8 {
    3
}

/// Fogli di custodia: solo amministratori, solo dalla console aperta sul server stesso, password richiesta.
async fn custody_export(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CustodyReq>,
) -> Response {
    let user = match require_admin(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    // Indirizzo reale della connessione (non X-Forwarded-For): deve essere locale.
    if !addr.ip().is_loopback() {
        let _ = st.db.audit(&user, "key-export-denied", "", "connessione non locale", &addr.ip().to_string()).await;
        return err(StatusCode::FORBIDDEN, "per sicurezza la chiave si esporta solo dalla console aperta sul server stesso (https://localhost)");
    }
    let ok = match st.db.get_user(&user).await {
        Ok(Some(u)) => verify_password(&req.password, &u.pw_hash),
        _ => false,
    };
    if !ok {
        let _ = st.db.audit(&user, "key-export-denied", "", "password errata", &addr.ip().to_string()).await;
        return err(StatusCode::UNAUTHORIZED, "password non corretta");
    }
    match crate::custody::sheets(&st.cfg.private_key_file, &st.cfg.organization, req.threshold, req.shares) {
        Ok(c) => {
            let _ = st.db.audit(&user, "key-exported", &format!("{} su {}", req.threshold, req.shares), &c.key_id, &addr.ip().to_string()).await;
            tracing::warn!(%user, "fogli di custodia della chiave privata generati");
            Json(c).into_response()
        }
        Err(e) => err(StatusCode::BAD_REQUEST, &format!("{e:#}")),
    }
}

// ---------------------------------------------------------------- Criteri di protezione USB

/// Postazione registrata e non revocata che presenta il certificato.
/// Versione del client dichiarata nell'intestazione X-Kripta-Version (dalla 2.3.1).
fn client_version(headers: &HeaderMap) -> Option<String> {
    let v = headers.get("x-kripta-version")?.to_str().ok()?.trim();
    let ok = !v.is_empty() && v.len() <= 32 && v.chars().all(|c| c.is_ascii_alphanumeric() || ".-+".contains(c));
    ok.then(|| v.to_string())
}

async fn registered_device(st: &AppState, peer: &PeerCert) -> Result<crate::db::DeviceRow, Response> {
    let Some(fp) = &peer.0 else {
        return Err(err_code(StatusCode::UNAUTHORIZED, "device_unknown", "postazione non registrata"));
    };
    match st.db.device_by_cert(fp).await {
        Ok(Some(d)) if d.revoked => Err(err_code(StatusCode::FORBIDDEN, "device_revoked", "postazione revocata dall'amministratore")),
        Ok(Some(d)) => Ok(d),
        _ => Err(err_code(StatusCode::UNAUTHORIZED, "device_unknown", "postazione non registrata")),
    }
}

/// Criteri firmati per la postazione (la firma è verificata dal processo privilegiato del client).
async fn device_policy(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(peer): Extension<PeerCert>,
    headers: HeaderMap,
) -> Response {
    let d = match registered_device(&st, &peer).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    if !frozen(&st) {
        let ip = client_ip(&st, &headers, &addr);
        let _ = st.db.touch_device(&d.id, &ip, client_version(&headers).as_deref()).await;
    }
    let Some(sk) = &st.signing_key else {
        return err(StatusCode::SERVICE_UNAVAILABLE, "server senza chiave di firma");
    };
    let p = st.policy.read().await.clone();
    match kripta_core::policy::sign(&p.policy, &st.cfg.organization, p.issued_unix, sk) {
        Ok(signed) => Json(signed).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "firma dei criteri non riuscita"),
    }
}

#[derive(Deserialize)]
struct ReportReq {
    kind: String,
    #[serde(default)]
    detail: String,
}

/// Segnalazioni delle postazioni (minacce trovate, stato dei criteri): finiscono nel registro di audit.
async fn device_report(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(peer): Extension<PeerCert>,
    headers: HeaderMap,
    Json(req): Json<ReportReq>,
) -> Response {
    if frozen(&st) {
        return migrating_err();
    }
    let d = match registered_device(&st, &peer).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let kind = match req.kind.as_str() {
        "av-detection" => "av-detection",
        "policy-status" => "policy-status",
        "av-scan" => "av-scan",
        _ => return err(StatusCode::BAD_REQUEST, "tipo di segnalazione sconosciuto"),
    };
    let ip = client_ip(&st, &headers, &addr);
    let _ = st.db.touch_device(&d.id, &ip, client_version(&headers).as_deref()).await;
    let detail = format!("{}@{}: {}", d.username, d.hostname, clip(&req.detail, 2000));
    let _ = st.db.audit(&format!("postazione {}", d.hostname), kind, &d.id, &detail, &ip).await;
    if kind == "av-detection" {
        tracing::warn!(device = %d.id, "minaccia segnalata: {}", req.detail);
        let a = st.backup.read().await.1.clone();
        if a.enabled {
            let org = st.cfg.organization.clone();
            tokio::spawn(async move {
                let _ = crate::backup::send_mail(&a, &format!("[Kripta] Minaccia su un'unità USB — {org}"), &format!("{detail}\n\nVerificare la postazione. Dettagli nel registro di audit della console.\n")).await;
            });
        }
    }
    Json(json!({})).into_response()
}

#[derive(Deserialize)]
struct UnlockReq {
    volume_id: uuid::Uuid,
    /// Contenuto sigillato del blocco organizzazione dell'unità (base64), se presente.
    #[serde(default)]
    sealed: String,
}

/// Sblocco automatico "online" e riconoscimento delle unità aziendali (fase 4).
///
/// La postazione (mTLS, registrata e non revocata) invia l'ID del volume e il blocco sigillato
/// letto dall'unità. Il server:
/// * considera aziendale l'unità solo se ne ha ricevuto il deposito della chiave di ripristino
///   (un blocco sigillato con la chiave pubblica, che chiunque può creare, non basta);
/// * apre il blocco con la propria chiave privata, verifica che appartenga allo stesso volume e
///   restituisce password e keyfile del volume, se il blocco li contiene;
/// * registra ogni sblocco nel registro di audit.
async fn device_unlock(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(peer): Extension<PeerCert>,
    headers: HeaderMap,
    Json(req): Json<UnlockReq>,
) -> Response {
    let ip = client_ip(&st, &headers, &addr);
    let vol = req.volume_id.to_string();
    let d = match registered_device(&st, &peer).await {
        Ok(d) => d,
        Err(r) => {
            let _ = st.db.audit("client", "unlock-rejected", &vol, "postazione non registrata o revocata", &ip).await;
            return r;
        }
    };
    let _ = st.db.touch_device(&d.id, &ip, client_version(&headers).as_deref()).await;
    let cache_days = st.policy.read().await.policy.unlock_cache_days;
    let company = match st.db.escrow_exists(&vol).await {
        Ok(b) => b,
        Err(e) => {
            tracing::error!("db: {e}");
            return err(StatusCode::INTERNAL_SERVER_ERROR, "errore dell'archivio");
        }
    };
    let who = format!("{}@{}", d.username, d.hostname);
    if !company {
        let _ = st.db.audit(&format!("postazione {}", d.hostname), "unlock-unknown", &vol, &format!("{who}: unità non registrata presso il server"), &ip).await;
        return Json(json!({ "company": false, "cache_days": cache_days })).into_response();
    }
    let (mut password, mut keyfile) = (None, None);
    if !req.sealed.is_empty() {
        match kripta_core::orgblock::open(&req.sealed, &st.sk) {
            Ok(s) if s.volume_id == req.volume_id => {
                password = s.password.clone();
                keyfile = s.keyfile.clone();
            }
            _ => {
                let _ = st.db.audit(&format!("postazione {}", d.hostname), "unlock-rejected", &vol, &format!("{who}: blocco organizzazione non valido"), &ip).await;
                return err(StatusCode::BAD_REQUEST, "blocco organizzazione non valido");
            }
        }
    }
    let action = if password.is_some() { "auto-unlock" } else { "unlock-check" };
    let _ = st.db.audit(&format!("postazione {}", d.hostname), action, &vol, &who, &ip).await;
    Json(json!({ "company": true, "password": password, "keyfile": keyfile, "cache_days": cache_days })).into_response()
}

async fn policy_get(State(st): St, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&st, &headers, false) {
        return r;
    }
    let p = st.policy.read().await.clone();
    Json(json!({ "policy": p.policy, "issued_unix": p.issued_unix })).into_response()
}

async fn policy_save(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(policy): Json<kripta_core::policy::Policy>,
) -> Response {
    let user = match require_admin(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let cur = st.policy.read().await.issued_unix;
    let p = crate::PolicyCfg { policy, issued_unix: (now() as u64).max(cur + 1) };
    if let Err(e) = crate::save_policy(&st.cfg.path, &p) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, &format!("salvataggio: {e:#}"));
    }
    let detail = serde_json::to_string(&p.policy).unwrap_or_default();
    *st.policy.write().await = p.clone();
    let _ = st.db.audit(&user, "policy-changed", "", &detail, &client_ip(&st, &headers, &addr)).await;
    Json(json!({ "policy": p.policy, "issued_unix": p.issued_unix })).into_response()
}

// ---------------------------------------------------------------- Aggiornamenti di Kripta

fn update_dir(st: &AppState) -> std::path::PathBuf {
    crate::updates_dir(&st.cfg.path)
}

async fn update_refresh(st: &AppState) -> crate::update::Check {
    let mut c = crate::update::check("it").await;
    c.error = crate::update::plain(&c.error);
    if !c.error.is_empty() {
        tracing::warn!("controllo degli aggiornamenti: {}", c.error);
    } else if c.available {
        tracing::info!("aggiornamento disponibile: Kripta {} (in uso {})", c.latest, c.current);
    }
    *st.update_check.write().await = c.clone();
    c
}

/// Avvia l'installazione (download e verifica qui, installer in un processo separato).
async fn update_start(st: &Arc<AppState>, user: &str, ip: &str) -> Result<String> {
    let _busy = st.update_busy.try_lock().map_err(|_| anyhow::anyhow!("installazione già in corso"))?;
    let method = crate::update::detect().ok_or_else(|| anyhow::anyhow!("questa installazione di Kripta non si aggiorna da sola: scaricare il pacchetto dal sito"))?;
    let v = crate::update::install(&method, &update_dir(st), &|_, _| {}).await.map_err(|e| anyhow::anyhow!(crate::update::plain(&format!("{e:#}"))))?;
    let _ = st.db.audit(user, "update-install", "", &format!("{} → {v}", crate::update::CURRENT), ip).await;
    tracing::info!("installazione di Kripta {v} avviata da {user}");
    Ok(v)
}

/// Controllo un minuto dopo l'avvio e poi ogni 24 ore; installazione automatica (se attiva)
/// nell'ora scelta.
async fn update_scheduler(st: Arc<AppState>) {
    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    let mut last_check = 0i64;
    loop {
        if now() - last_check >= crate::update::CHECK_EVERY_SECS {
            update_refresh(&st).await;
            last_check = now();
        }
        let u = st.updates.read().await.clone();
        let c = st.update_check.read().await.clone();
        let hour = chrono::Timelike::hour(&chrono::Local::now()) as u8;
        if u.auto_install && c.available && c.supported && hour == u.hour && !frozen(&st) {
            // Controllo fresco subito prima dell'installazione.
            let c = update_refresh(&st).await;
            if c.available && c.supported {
                if let Err(e) = update_start(&st, "automatico", "").await {
                    tracing::warn!("installazione automatica non riuscita: {e:#}");
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(15 * 60)).await;
    }
}

fn update_json(c: &crate::update::Check, u: &crate::UpdatesCfg, dir: &std::path::Path) -> serde_json::Value {
    let inst = crate::update::InstallState::load(dir).unwrap_or_default();
    json!({
        "check": c,
        "auto_install": u.auto_install,
        "hour": u.hour,
        "installing": { "version": inst.version, "status": inst.status(), "started_unix": inst.started_unix },
    })
}

async fn update_get(State(st): St, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&st, &headers, false) {
        return r;
    }
    let mut c = st.update_check.read().await.clone();
    if c.checked_unix == 0 {
        c = update_refresh(&st).await;
    }
    let u = st.updates.read().await.clone();
    Json(update_json(&c, &u, &update_dir(&st))).into_response()
}

async fn update_check_now(State(st): St, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&st, &headers, false) {
        return r;
    }
    let c = update_refresh(&st).await;
    let u = st.updates.read().await.clone();
    Json(update_json(&c, &u, &update_dir(&st))).into_response()
}

async fn update_install(State(st): St, ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let user = match require_admin(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match update_start(&st, &user, &client_ip(&st, &headers, &addr)).await {
        Ok(v) => Json(json!({ "version": v })).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, &format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct UpdateConfigReq {
    auto_install: bool,
    hour: u8,
}

async fn update_config(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<UpdateConfigReq>,
) -> Response {
    let user = match require_admin(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if req.hour > 23 {
        return err(StatusCode::BAD_REQUEST, "ora non valida (0–23)");
    }
    let u = crate::UpdatesCfg { auto_install: req.auto_install, hour: req.hour };
    if let Err(e) = crate::save_updates(&st.cfg.path, &u) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, &format!("salvataggio: {e:#}"));
    }
    *st.updates.write().await = u.clone();
    let detail = if u.auto_install { format!("automatico alle {:02}:00", u.hour) } else { "solo avviso".into() };
    let _ = st.db.audit(&user, "update-settings", "", &detail, &client_ip(&st, &headers, &addr)).await;
    let c = st.update_check.read().await.clone();
    Json(update_json(&c, &u, &update_dir(&st))).into_response()
}

// ---------------------------------------------------------------- Migrazione verso un altro server

#[derive(Deserialize)]
struct MigrateExportReq {
    password: String,
}

/// Il nuovo server chiede il pacchetto di migrazione (amministratore, password richiesta di nuovo).
/// Da questo momento le modifiche sono sospese fino alla conferma, all'annullamento o alla scadenza.
async fn migrate_export(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<MigrateExportReq>,
) -> Response {
    let (user, role) = match auth_any(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let ip = client_ip(&st, &headers, &addr);
    if role != "admin" {
        return err(StatusCode::FORBIDDEN, "riservato agli amministratori");
    }
    let ok = match st.db.get_user(&user).await {
        Ok(Some(u)) => verify_password(&req.password, &u.pw_hash),
        _ => false,
    };
    if !ok {
        let _ = st.db.audit(&user, "migration-denied", "", "password errata", &ip).await;
        return err(StatusCode::UNAUTHORIZED, "password non corretta");
    }
    let Some(fp) = st.fingerprint.clone() else {
        return err(StatusCode::BAD_REQUEST, "questo server non usa il TLS integrato: migrazione automatica non disponibile");
    };
    {
        let mut m = st.migration.lock().unwrap();
        if m.as_ref().is_some_and(|x| x.until > now()) {
            return err(StatusCode::CONFLICT, "c'è già una migrazione in corso: attendere o annullarla");
        }
        // Sospensione prima dell'esportazione: nulla di nuovo può arrivare dopo la copia.
        *m = Some(Migration { id: String::new(), sha256: String::new(), user: user.clone(), until: now() + crate::migrate::FREEZE_SECS });
    }
    let _ = st.db.audit(&user, "migration-export", &ip, "modifiche sospese fino alla conferma del nuovo server", &ip).await;
    tracing::warn!(%user, %ip, "migrazione verso un altro server: esportazione");
    let bundle = match crate::migrate::build_bundle(&st.cfg, &st.db, &st.public_key, &fp).await {
        Ok(b) => b,
        Err(e) => {
            *st.migration.lock().unwrap() = None;
            return err(StatusCode::INTERNAL_SERVER_ERROR, &format!("preparazione del pacchetto: {e:#}"));
        }
    };
    let text = zeroize::Zeroizing::new(serde_json::to_string(&bundle).unwrap_or_default());
    let sha = sha256_hex(text.as_bytes());
    let id = random_hex(16);
    if let Some(m) = st.migration.lock().unwrap().as_mut() {
        m.id = id.clone();
        m.sha256 = sha.clone();
    }
    Json(json!({ "id": id, "sha256": sha, "bundle": text.as_str() })).into_response()
}

#[derive(Deserialize)]
struct MigrateFinishReq {
    id: String,
    #[serde(default)]
    sha256: String,
}

fn current_migration(st: &AppState, user: &str, id: &str) -> bool {
    let m = st.migration.lock().unwrap();
    m.as_ref().is_some_and(|x| !x.id.is_empty() && ct_eq(x.id.as_bytes(), id.as_bytes()) && x.user == user && x.until > now())
}

/// Il nuovo server ha importato e verificato tutto: questo server cancella i propri dati e si ferma.
async fn migrate_finish(
    State(st): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<MigrateFinishReq>,
) -> Response {
    let (user, _) = match auth_any(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if !current_migration(&st, &user, &req.id) {
        return err(StatusCode::CONFLICT, "nessuna migrazione in corso con questo identificativo (scaduta?)");
    }
    let sha_ok = st.migration.lock().unwrap().as_ref().is_some_and(|m| ct_eq(m.sha256.as_bytes(), req.sha256.as_bytes()));
    if !sha_ok {
        return err(StatusCode::BAD_REQUEST, "il pacchetto confermato non corrisponde a quello inviato");
    }
    let ip = client_ip(&st, &headers, &addr);
    tracing::warn!(%user, %ip, "migrazione completata dal nuovo server: cancellazione dei dati di questo server");
    let st2 = st.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        crate::migrate::wipe_source(&st2.cfg, &st2.db).await;
        st2.stop.notify_one();
    });
    Json(json!({ "wiped": true })).into_response()
}

#[derive(Deserialize)]
struct MigrateAbortReq {
    id: String,
}

/// Migrazione non riuscita sul nuovo server: si riprende a funzionare normalmente.
async fn migrate_abort(State(st): St, ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(req): Json<MigrateAbortReq>) -> Response {
    let (user, _) = match auth_any(&st, &headers, true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if !current_migration(&st, &user, &req.id) {
        return err(StatusCode::CONFLICT, "nessuna migrazione in corso con questo identificativo");
    }
    *st.migration.lock().unwrap() = None;
    let _ = st.db.audit(&user, "migration-aborted", "", "il server riprende a funzionare", &client_ip(&st, &headers, &addr)).await;
    Json(json!({})).into_response()
}

#[cfg(test)]
mod tests {
    use super::client_host;

    #[test]
    fn client_host_accepts_names_and_ips() {
        assert_eq!(client_host("", "kripta.acme.local").unwrap(), "kripta.acme.local");
        assert_eq!(client_host("  Kripta.Azienda.IT. ", "srv").unwrap(), "kripta.azienda.it");
        assert_eq!(client_host("203.0.113.7", "srv").unwrap(), "203.0.113.7");
        assert_eq!(client_host("[2001:db8::1]", "srv").unwrap(), "2001:db8::1");
        assert_eq!(client_host("2001:db8::1", "srv").unwrap(), "2001:db8::1");
        assert_eq!(client_host("https://Kripta.Azienda.it/", "srv").unwrap(), "kripta.azienda.it");
        assert_eq!(client_host("https://203.0.113.7", "srv").unwrap(), "203.0.113.7");
    }

    #[test]
    fn client_host_rejects_urls_ports_and_junk() {
        assert!(client_host("", "").is_err());
        assert!(client_host("http://kripta.azienda.it", "srv").is_err());
        assert!(client_host("https://kripta.azienda.it/console", "srv").is_err());
        assert!(client_host("kripta.azienda.it:8443", "srv").is_err());
        assert!(client_host("kripta azienda", "srv").is_err());
        assert!(client_host("-bad.example", "srv").is_err());
        assert!(client_host("a..b", "srv").is_err());
        assert!(client_host("kripta.azienda.it/path", "srv").is_err());
    }
}

#[cfg(test)]
mod cookie_tests {
    use super::*;

    #[test]
    fn session_cookie_found_in_any_cookie_header() {
        let mut h = HeaderMap::new();
        h.append(header::COOKIE, "altro=1".parse().unwrap());
        h.append(header::COOKIE, format!("{COOKIE}=abc").parse().unwrap());
        assert_eq!(cookie_token(&h).as_deref(), Some("abc"));
        let mut h = HeaderMap::new();
        h.append(header::COOKIE, format!("a=1; {COOKIE}=def; b=2").parse().unwrap());
        assert_eq!(cookie_token(&h).as_deref(), Some("def"));
        assert_eq!(cookie_token(&HeaderMap::new()), None);
    }
}

//! Configurazione iniziale dal browser, per i server senza schermo (es. Raspberry Pi).
//!
//! Finché il server non è configurato, `serve --setup-if-missing` (usato dal servizio del
//! pacchetto Linux) apre sulla stessa porta una pagina di configurazione con due scelte:
//!
//! * **Nuovo server**: nome/indirizzo, organizzazione, primo amministratore (come `init`);
//! * **Importa da un server esistente**: migrazione completa da un altro server Kripta
//!   (vedi [`crate::migrate`]), con conferma dell'impronta e credenziali di un amministratore.
//!
//! La pagina usa un certificato temporaneo e chiede un **codice di configurazione** monouso, scritto
//! in `setup-code` nella cartella del server (leggibile solo da root) e nel registro del servizio:
//! chi si trova sulla stessa rete non può configurare il server al posto dell'amministratore.
//! A configurazione completata la pagina si chiude e il server parte normalmente nello stesso processo.

use anyhow::{Context, Result};
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const MAX_FAILURES: u32 = 10;
const LOCKOUT_SECS: i64 = 600;

struct SetupState {
    code: String,
    dir: PathBuf,
    info_file: PathBuf,
    port: u16,
    failures: Mutex<(u32, i64)>,
    busy: tokio::sync::Mutex<()>,
    done: tokio::sync::Notify,
}

type St = State<Arc<SetupState>>;

pub fn code_path(dir: &Path) -> PathBuf {
    dir.join("setup-code")
}

fn norm(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_uppercase()
}

/// Codice di configurazione (creato alla prima richiesta, valido finché il server non è configurato).
pub fn ensure_code(dir: &Path) -> Result<String> {
    let p = code_path(dir);
    if let Ok(c) = std::fs::read_to_string(&p) {
        if norm(&c).len() == 8 {
            return Ok(c.trim().to_string());
        }
    }
    crate::secure_dir(dir)?;
    // Senza caratteri ambigui (0/O, 1/I/L).
    const ALPHA: &[u8] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";
    let mut b = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    let s: String = b.iter().map(|x| ALPHA[*x as usize % ALPHA.len()] as char).collect();
    let code = format!("{}-{}", &s[..4], &s[4..]);
    crate::write_private(&p, code.as_bytes())?;
    Ok(code)
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

/// Verifica intestazione anti-CSRF e codice (con blocco dopo troppi tentativi).
fn check(st: &SetupState, headers: &HeaderMap, code: &str) -> Result<(), Response> {
    if headers.get("x-kripta-portal").map(|v| v.as_bytes()) != Some(b"1") {
        return Err(err(StatusCode::FORBIDDEN, "richiesta non consentita"));
    }
    let now = crate::db::now();
    let mut f = st.failures.lock().unwrap();
    if f.0 >= MAX_FAILURES && now - f.1 < LOCKOUT_SECS {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "troppi tentativi con un codice errato: riprovare tra 10 minuti"));
    }
    let (a, b) = (norm(code), norm(&st.code));
    let same = a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0;
    if !same {
        if now - f.1 >= LOCKOUT_SECS {
            *f = (0, now);
        }
        f.0 += 1;
        return Err(err(StatusCode::UNAUTHORIZED, "codice di configurazione non corretto"));
    }
    *f = (0, now);
    Ok(())
}

async fn page() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], include_str!("../portal/setup.html"))
}
async fn script() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/javascript; charset=utf-8")], include_str!("../portal/setup.js"))
}
async fn css() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], include_str!("../portal/portal.css"))
}
async fn emblem() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/png")], &include_bytes!("../../../app/ui/assets/emblem.png")[..])
}

#[derive(Deserialize)]
struct NewReq {
    code: String,
    host: String,
    #[serde(default)]
    organization: String,
    admin: String,
    password: String,
}

async fn new_server(State(st): St, headers: HeaderMap, Json(r): Json<NewReq>) -> Response {
    if let Err(e) = check(&st, &headers, &r.code) {
        return e;
    }
    let Ok(_g) = st.busy.try_lock() else { return err(StatusCode::CONFLICT, "configurazione già in corso") };
    let o = crate::InitOptions {
        dir: st.dir.clone(),
        info_file: st.info_file.clone(),
        hosts: r.host.split(',').map(str::to_string).collect(),
        port: st.port,
        organization: r.organization.trim().to_string(),
        admin_user: r.admin.trim().to_string(),
        admin_password: r.password,
        storage: None,
    };
    match tokio::task::spawn_blocking(move || crate::init(&o)).await {
        Ok(Ok(s)) => {
            st.done.notify_one();
            Json(json!({ "fingerprint": s.fingerprint, "signing_fingerprint": s.signing_fingerprint, "port": st.port })).into_response()
        }
        Ok(Err(e)) => err(StatusCode::BAD_REQUEST, &format!("{e:#}")),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "errore interno"),
    }
}

#[derive(Deserialize)]
struct ProbeReq {
    code: String,
    address: String,
}

async fn probe(State(st): St, headers: HeaderMap, Json(r): Json<ProbeReq>) -> Response {
    if let Err(e) = check(&st, &headers, &r.code) {
        return e;
    }
    match crate::migrate::probe(&r.address).await {
        Ok(p) => Json(p).into_response(),
        Err(e) => err(StatusCode::BAD_GATEWAY, &format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct ImportReq {
    code: String,
    address: String,
    fingerprint: String,
    username: String,
    password: String,
}

async fn import(State(st): St, ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(r): Json<ImportReq>) -> Response {
    if let Err(e) = check(&st, &headers, &r.code) {
        return e;
    }
    let Ok(_g) = st.busy.try_lock() else { return err(StatusCode::CONFLICT, "migrazione già in corso") };
    tracing::warn!(from = %r.address, by = %addr.ip(), "migrazione da un altro server");
    let o = crate::migrate::PullOptions {
        address: r.address,
        fingerprint: r.fingerprint,
        username: r.username.trim().to_string(),
        password: r.password,
        dir: st.dir.clone(),
        info_file: st.info_file.clone(),
    };
    match crate::migrate::pull(&o, &|m| tracing::info!("{m}")).await {
        Ok(s) => {
            st.done.notify_one();
            Json(s).into_response()
        }
        Err(e) => err(StatusCode::BAD_GATEWAY, &format!("{e:#}")),
    }
}

/// Pagina di configurazione sulla porta indicata; ritorna quando il server è configurato.
pub fn run(config_path: &Path, info_file: &Path, port: u16) -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = config_path.parent().map(Path::to_path_buf).unwrap_or_default();
    let code = ensure_code(&dir)?;
    let host = gethostname();
    let id = kripta_core::identity::generate_server(&[host.clone(), "kripta-setup".into()]).context("certificato temporaneo")?;
    let (cert, key) = (dir.join("setup-tls-cert.pem"), dir.join("setup-tls-key.pem"));
    crate::write_public(&cert, id.cert_pem.as_bytes())?;
    crate::write_private(&key, id.key_pem.as_bytes())?;
    let acceptor = crate::tls::acceptor(&cert, &key)?;
    crate::service::open_firewall(port);

    println!("Kripta Server da configurare.");
    println!("  Aprire nel browser:      https://{host}:{port}/  (oppure l'indirizzo IP di questa macchina)");
    println!("  Codice di configurazione: {code}");
    println!("  Impronta del certificato temporaneo: {}", id.fingerprint);
    println!("  Il codice si legge anche con: sudo cat {}", code_path(&dir).display());

    let st = Arc::new(SetupState {
        code,
        dir: dir.clone(),
        info_file: info_file.to_path_buf(),
        port,
        failures: Mutex::new((0, 0)),
        busy: tokio::sync::Mutex::new(()),
        done: tokio::sync::Notify::new(),
    });
    let app = Router::new()
        .route("/", get(page))
        .route("/setup.js", get(script))
        .route("/portal.css", get(css))
        .route("/emblem.png", get(emblem))
        .route("/setup/api/new", post(new_server))
        .route("/setup/api/probe", post(probe))
        .route("/setup/api/import", post(import))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .with_state(st.clone());
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await.with_context(|| format!("porta {port} non disponibile"))?;
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(crate::tls::run_listener(listener, Some(acceptor), app, rx));
        st.done.notified().await;
        // Il browser riceve la risposta prima della chiusura della pagina.
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let _ = tx.send(true);
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        Ok::<_, anyhow::Error>(())
    })?;
    drop(rt);
    for p in [code_path(&dir), cert, key] {
        let _ = std::fs::remove_file(p);
    }
    println!("Configurazione completata: avvio del server.");
    Ok(())
}

fn gethostname() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        if unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) } == 0 {
            let n = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            let h = String::from_utf8_lossy(&buf[..n]).trim().to_string();
            if !h.is_empty() {
                return if h.contains('.') { h } else { format!("{h}.local") };
            }
        }
        "localhost".into()
    }
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "localhost".into())
    }
}

//! Comandi invocati dall'interfaccia web.

use crate::config::Config;
use crate::devices;
use crate::escrow_client;
use crate::helper::run_privileged;
use crate::protocol::{KeyEscrowResult, Request, UnlockResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tauri::{AppHandle, Emitter, Manager, State};
use zeroize::Zeroize;

pub struct AppState {
    pub pending_dir: PathBuf,
    /// target -> punto di montaggio delle unità sbloccate in questa sessione.
    pub unlocked: Mutex<HashMap<String, String>>,
    pub busy: AtomicBool,
    /// Cartella dati dell'utente (lingue caricate, download).
    pub data_dir: PathBuf,
    /// File delle preferenze dell'utente.
    pub settings_path: PathBuf,
    /// Ultima versione di VeraCrypt trovata online.
    pub latest: Mutex<LatestCheck>,
    /// Voci del menu dell'icona, per tradurle quando cambia la lingua.
    pub tray_items: Mutex<Vec<(String, tauri::menu::MenuItem<tauri::Wry>)>>,
    /// Ultimo controllo degli aggiornamenti di Kripta.
    pub app_update: Mutex<Option<kripta_escrow::update::Check>>,
}

#[derive(Default, Clone, Serialize)]
pub struct LatestCheck {
    pub release: Option<crate::vcsetup::Release>,
    pub checked_unix: u64,
    pub error: String,
}

type CmdResult<T> = Result<T, String>;

fn e<E: std::fmt::Display>(err: E) -> String {
    format!("{err:#}")
}

struct BusyGuard<'a>(&'a AtomicBool);
impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}
fn acquire(state: &AppState) -> CmdResult<BusyGuard<'_>> {
    if state.busy.swap(true, Ordering::SeqCst) {
        return Err(m!("err.busy"));
    }
    Ok(BusyGuard(&state.busy))
}

#[derive(Serialize)]
pub struct Status {
    config_ok: bool,
    config_error: String,
    config_path: String,
    server_ok: bool,
    server_error: String,
    veracrypt: crate::veracrypt::VeraCryptInfo,
    os: String,
    hostname: String,
    pending: usize,
    service: bool,
    app_version: String,
    /// Ruolo dell'installazione (None = primo avvio: scegliere Server / Client).
    role: Option<crate::role::RoleInfo>,
    organization: String,
    /// Stato della postazione presso il server: "registered", "revoked", "unknown", "legacy", "".
    device: String,
    /// Archivio dei segreti della postazione ("keychain", "dpapi", "systemd-creds", "file").
    secret_store: String,
    last_sync_unix: u64,
    /// Proposta iniziale della cancellazione sicura completa nella procedura di cifratura
    /// (configurazione aziendale; uso personale: no, è facoltativa e lunga).
    full_wipe_default: bool,
    /// Avviato dal kit di apertura di una chiavetta (computer senza Kripta).
    kit_mode: bool,
    /// Alla cifratura si può aggiungere il kit di apertura.
    kit_allowed: bool,
}

/// Servizio privilegiato in ascolto (le chiamate al server passano da lì).
pub fn service_available() -> bool {
    #[cfg(unix)]
    let s = std::path::Path::new(crate::helper::unix::SERVICE_SOCKET).exists();
    #[cfg(windows)]
    let s = crate::helper::win::available();
    s || crate::util::is_elevated()
}

#[tauri::command]
pub async fn status(state: State<'_, AppState>) -> CmdResult<Status> {
    let role = crate::role::load();
    let personal = role.as_ref().is_some_and(|r| r.is_personal());
    let cfg = Config::load();
    // Raggiungibilità dall'interfaccia (senza certificato della postazione); lo stato della
    // registrazione e la coda arrivano dal servizio privilegiato, che è l'unico a parlare col server.
    let sync = crate::company::read_status();
    let (server_ok, server_error, device) = match (&cfg, personal) {
        (_, true) => (false, String::new(), String::new()),
        (Ok(c), false) => match escrow_client::hello(c).await {
            Ok(_) if !c.is_v2() => (true, String::new(), "legacy".into()),
            Ok(_) => (true, String::new(), sync.device.clone()),
            Err(err) => (false, e(err), String::new()),
        },
        (Err(_), false) => (false, String::new(), String::new()),
    };
    let service = service_available();
    let organization = cfg.as_ref().map(|c| c.organization.clone()).unwrap_or_default();
    // In modalità personale la configurazione aziendale non serve.
    let (config_ok, config_error) = if personal {
        (true, String::new())
    } else {
        (cfg.is_ok(), cfg.as_ref().err().map(e).unwrap_or_default())
    };
    Ok(Status {
        role,
        organization,
        device,
        config_ok,
        config_error,
        config_path: crate::config::path().display().to_string(),
        server_ok,
        server_error,
        veracrypt: crate::veracrypt::info(cfg.as_ref().map(|c| c.veracrypt_path.as_str()).unwrap_or("")),
        os: crate::util::os_name().into(),
        hostname: crate::util::hostname(),
        pending: escrow_client::pending_count(&crate::company::pending_dir()) + escrow_client::pending_count(&state.pending_dir),
        service,
        app_version: env!("CARGO_PKG_VERSION").into(),
        secret_store: sync.secret_store,
        last_sync_unix: sync.last_sync_unix,
        full_wipe_default: !personal && cfg.as_ref().is_ok_and(|c| c.full_wipe),
        kit_mode: crate::kit::kit_mode(),
        kit_allowed: crate::kit::allowed(),
    })
}

#[tauri::command]
pub async fn list_devices() -> CmdResult<Vec<devices::Disk>> {
    tauri::async_runtime::spawn_blocking(devices::list).await.map_err(e)?.map_err(e)
}

#[tauri::command]
pub fn check_password(password: String) -> Option<String> {
    let mut p = password;
    let r = kripta_core::validate_password(&p).err().map(str::to_string);
    p.zeroize();
    r
}

#[tauri::command]
pub fn unlocked(state: State<'_, AppState>) -> HashMap<String, String> {
    state.unlocked.lock().unwrap().clone()
}

/// Esegue una richiesta privilegiata in un thread, inoltrando l'avanzamento come evento `op-progress`.
async fn privileged(app: &AppHandle, req: Request) -> CmdResult<Value> {
    let app2 = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        run_privileged(&req, &|phase, pct, detail| {
            let _ = app2.emit("op-progress", json!({ "phase": phase, "pct": pct, "detail": detail }));
        })
    })
    .await
    .map_err(e)?
    .map_err(e)
}

/// Esito per l'interfaccia. Il deposito presso il server lo esegue il processo privilegiato.
fn escrow(r: &KeyEscrowResult) -> Value {
    let base = json!({ "volume_id": r.volume_id, "profile": r.profile, "auto_unlock": r.auto_unlock, "keyfile": r.keyfile,
        "kit": r.kit, "kit_error": r.kit_error });
    let mut v = match &r.personal_key {
        // Modalità personale: nessun server, la chiave va mostrata all'utente.
        Some(k) => json!({ "personal": true, "recovery_key": k }),
        None => json!({ "escrowed": r.escrowed, "escrow_error": r.escrow_error }),
    };
    if let (Some(o), Some(b)) = (v.as_object_mut(), base.as_object()) {
        o.extend(b.clone());
    }
    v
}

#[tauri::command]
pub async fn encrypt(
    app: AppHandle,
    state: State<'_, AppState>,
    target: String,
    password: String,
    full_wipe: Option<bool>,
    kit: Option<bool>,
    label: Option<String>,
) -> CmdResult<Value> {
    let _g = acquire(&state)?;
    let label = crate::veracrypt::volume_label(label.as_deref().unwrap_or(""));
    // Aziendale: registrazione e raggiungibilità del server sono verificate dal processo
    // privilegiato PRIMA di modificare il disco.
    let v = privileged(&app, Request::Encrypt { target, password, full_wipe, kit: kit.unwrap_or(false), label }).await?;
    let r: KeyEscrowResult = serde_json::from_value(v).map_err(e)?;
    Ok(escrow(&r))
}

/// Interrompe la cancellazione sicura in corso: `mode` = "skip" (prosegue con la cifratura)
/// o "abort" (annulla l'operazione).
#[tauri::command]
pub fn cancel_operation(mode: String) -> CmdResult<()> {
    let code = crate::engine::cancel_code(&mode).ok_or_else(|| "modalità di interruzione non valida".to_string())?;
    crate::helper::request_cancel(code);
    Ok(())
}

#[tauri::command]
pub async fn unlock(
    app: AppHandle,
    state: State<'_, AppState>,
    target: String,
    password: String,
    keyfile: Option<String>,
) -> CmdResult<UnlockResult> {
    let _g = acquire(&state)?;
    let (uid, gid) = ids();
    let keyfile = match keyfile.filter(|k| !k.is_empty()) {
        Some(p) => Some(read_keyfile(&p)?),
        None => None,
    };
    let v = privileged(&app, Request::Unlock { target: target.clone(), password, uid, gid, keyfile }).await?;
    finish_unlock(&app, &state, target, v)
}

fn ids() -> (u32, u32) {
    #[cfg(unix)]
    let r = unsafe { (libc::getuid(), libc::getgid()) };
    #[cfg(windows)]
    let r = (0, 0);
    r
}

/// Keyfile scelto dall'utente: letto con i suoi permessi e passato al servizio (base64).
fn read_keyfile(path: &str) -> CmdResult<String> {
    use base64::Engine;
    use std::io::Read;
    let mut buf = Vec::new();
    std::fs::File::open(path).map_err(e)?.take(kripta_core::profile::KEYFILE_MAX_READ as u64).read_to_end(&mut buf).map_err(e)?;
    if buf.is_empty() {
        return Err(m!("err.keyfile_invalid"));
    }
    let b = base64::engine::general_purpose::STANDARD.encode(&buf);
    buf.zeroize();
    Ok(b)
}

/// Postazione aziendale: sblocco automatico (nessuna password).
#[tauri::command]
pub async fn auto_unlock(app: AppHandle, state: State<'_, AppState>, target: String) -> CmdResult<UnlockResult> {
    let _g = acquire(&state)?;
    let (uid, gid) = ids();
    let v = privileged(&app, Request::AutoUnlock { target: target.clone(), uid, gid }).await?;
    finish_unlock(&app, &state, target, v)
}

fn finish_unlock(app: &AppHandle, state: &AppState, target: String, v: Value) -> CmdResult<UnlockResult> {
    let r: UnlockResult = serde_json::from_value(v).map_err(e)?;
    state.unlocked.lock().unwrap().insert(target.clone(), r.mount_point.clone());
    // Controllo antivirus del contenuto appena sbloccato (in background). Nessuna finestra del
    // file manager: l'unità resta montata e visibile, la apre l'utente (o il pulsante «Apri»).
    spawn_scan(app, r.mount_point.clone(), target, "unlock");
    Ok(r)
}

#[tauri::command]
pub async fn lock(app: AppHandle, state: State<'_, AppState>, target: String) -> CmdResult<()> {
    let _g = acquire(&state)?;
    let mp = state.unlocked.lock().unwrap().get(&target).cloned().ok_or(m!("err.not_unlocked"))?;
    privileged(&app, Request::Lock { target: target.clone(), mount_point: mp }).await?;
    state.unlocked.lock().unwrap().remove(&target);
    Ok(())
}

#[tauri::command]
pub async fn recover(
    app: AppHandle,
    state: State<'_, AppState>,
    target: String,
    recovery_key: String,
    new_password: String,
) -> CmdResult<Value> {
    let _g = acquire(&state)?;
    let v = privileged(&app, Request::Recover { target, recovery_key, new_password }).await?;
    let r: KeyEscrowResult = serde_json::from_value(v).map_err(e)?;
    Ok(escrow(&r))
}

#[tauri::command]
pub async fn probe(app: AppHandle, target: String) -> CmdResult<Value> {
    privileged(&app, Request::Probe { target }).await
}

#[tauri::command]
pub async fn change_password(
    app: AppHandle,
    state: State<'_, AppState>,
    target: String,
    old_password: String,
    new_password: String,
    keyfile: Option<String>,
) -> CmdResult<Value> {
    let _g = acquire(&state)?;
    let keyfile = match keyfile.filter(|k| !k.is_empty()) {
        Some(p) => Some(read_keyfile(&p)?),
        None => None,
    };
    privileged(&app, Request::ChangePassword { target, old_password, new_password, keyfile }).await
}

// ---------------------------------------------------------------- chiavette di sicurezza FIDO2

#[tauri::command]
pub async fn fido_unlock(app: AppHandle, state: State<'_, AppState>, target: String, pin: Option<String>) -> CmdResult<UnlockResult> {
    let _g = acquire(&state)?;
    let (uid, gid) = ids();
    let v = privileged(&app, Request::FidoUnlock { target: target.clone(), pin, uid, gid }).await?;
    finish_unlock(&app, &state, target, v)
}

#[tauri::command]
pub async fn fido_enroll(
    app: AppHandle,
    state: State<'_, AppState>,
    target: String,
    password: String,
    keyfile: Option<String>,
    pin: Option<String>,
    label: String,
) -> CmdResult<Value> {
    let _g = acquire(&state)?;
    let keyfile = match keyfile.filter(|k| !k.is_empty()) {
        Some(p) => Some(read_keyfile(&p)?),
        None => None,
    };
    privileged(&app, Request::FidoEnroll { target, password, keyfile, pin, label }).await
}

#[tauri::command]
pub async fn fido_remove(app: AppHandle, state: State<'_, AppState>, target: String, id: String) -> CmdResult<Value> {
    let _g = acquire(&state)?;
    privileged(&app, Request::FidoRemove { target, id }).await
}

#[tauri::command]
pub async fn fido_devices(app: AppHandle) -> CmdResult<Value> {
    privileged(&app, Request::FidoDevices).await
}

/// QR code (SVG) di un testo, es. la chiave di ripristino da salvare con il telefono.
#[tauri::command]
pub fn qr_svg(text: String) -> CmdResult<String> {
    use qrcode::render::svg;
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M).map_err(e)?;
    let out = code.render::<svg::Color>().min_dimensions(180, 180).quiet_zone(true).dark_color(svg::Color("#0b1f3a")).light_color(svg::Color("#ffffff")).build();
    // Solo l'elemento <svg> (senza prologo XML), per inserirlo nella pagina.
    Ok(out.find("<svg").map(|i| out[i..].to_string()).unwrap_or(out))
}

/// Uso personale: salva una copia del keyfile (profilo Massimo) nel percorso scelto.
#[tauri::command]
pub async fn export_keyfile(app: AppHandle, volume_id: String, path: String) -> CmdResult<()> {
    use base64::Engine;
    let v = privileged(&app, Request::ExportKeyfile { volume_id }).await?;
    let mut k = base64::engine::general_purpose::STANDARD.decode(v["keyfile"].as_str().unwrap_or("")).map_err(e)?;
    // il keyfile è un segreto: leggibile solo dall'utente fin dalla creazione
    let r = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&path)?;
        f.write_all(&k)?;
        f.sync_all()
    })()
    .map_err(e);
    k.zeroize();
    r
}

#[tauri::command]
pub async fn retry_pending(app: AppHandle, state: State<'_, AppState>) -> CmdResult<Value> {
    migrate_user_queue(&app, &state).await;
    privileged(&app, Request::ServerSync).await
}

/// Fino alla fase 3 la coda stava nella cartella dell'utente: le voci (sigillate) passano alla coda
/// del servizio privilegiato, che le invia.
pub async fn migrate_user_queue(app: &AppHandle, state: &AppState) {
    let Ok(rd) = std::fs::read_dir(&state.pending_dir) else { return };
    for p in rd.filter_map(|x| x.ok()).map(|x| x.path()).filter(|p| p.extension().is_some_and(|x| x == "json")) {
        let Ok(submission) = std::fs::read_to_string(&p) else { continue };
        if privileged(app, Request::QueueDeposit { submission }).await.is_ok() {
            let _ = std::fs::remove_file(&p);
        }
    }
}

/// Chiude la piccola finestra dello sblocco.
#[tauri::command]
pub fn close_mini(window: tauri::WebviewWindow) {
    if window.label() != "main" {
        let _ = window.destroy();
    }
}

/// Dalla piccola finestra: «Ho dimenticato la password» apre il recupero nella finestra principale.
#[tauri::command]
pub fn mini_forgot(app: AppHandle, target: String) {
    crate::show_main(&app);
    let _ = app.emit_to("main", "open-recover", target);
}

#[tauri::command]
pub fn open_path(path: String) -> CmdResult<()> {
    #[cfg(target_os = "macos")]
    let r = crate::util::command("open").arg(&path).spawn();
    #[cfg(target_os = "linux")]
    let r = crate::util::command("xdg-open").arg(&path).spawn();
    #[cfg(windows)]
    let r = crate::util::command("explorer.exe").arg(&path).spawn();
    // Il processo termina subito: va raccolto, altrimenti resta «zombie» finché Kripta è aperto.
    let mut child = r.map_err(e)?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// macOS: apre Impostazioni di Sistema → Privacy e sicurezza → Accesso completo al disco.
#[tauri::command]
pub fn open_disk_access_settings() -> CmdResult<()> {
    #[cfg(target_os = "macos")]
    {
        crate::util::command("open")
            .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")
            .spawn()
            .map(|_| ())
            .map_err(e)
    }
    #[cfg(not(target_os = "macos"))]
    Ok(())
}

#[tauri::command]
pub fn partition_options() -> crate::partition::Options {
    crate::partition::options()
}

#[tauri::command]
pub async fn partition(
    app: AppHandle,
    state: State<'_, AppState>,
    disk: String,
    expected_size: u64,
    scheme: String,
    parts: Vec<crate::partition::PartSpec>,
) -> CmdResult<Value> {
    let _g = acquire(&state)?;
    // Non ripartizionare un disco con un'unità Kripta ancora sbloccata.
    let disks = tauri::async_runtime::spawn_blocking(devices::list).await.map_err(e)?.map_err(e)?;
    if let Some(d) = disks.iter().find(|d| d.path == disk) {
        let open = state.unlocked.lock().unwrap().clone();
        if d.targets.iter().any(|t| open.contains_key(&t.path)) {
            return Err(m!("err.disk_has_unlocked"));
        }
    }
    privileged(&app, Request::Partition { disk, expected_size, scheme, parts }).await
}

// ------------------------------------------------------------------ preferenze e lingue

#[derive(Serialize, Deserialize, Clone)]
pub struct Settings {
    /// Codice della lingua scelta ("" = lingua del sistema).
    #[serde(default)]
    pub language: String,
    /// Verifica all'avvio se esiste una versione più recente di VeraCrypt.
    #[serde(default = "yes")]
    pub update_check: bool,
    /// Avvio automatico all'accesso, in background con l'icona nella barra dei menu / area di notifica.
    #[serde(default = "yes")]
    pub autostart: bool,
}
fn yes() -> bool {
    true
}
impl Default for Settings {
    fn default() -> Self {
        Settings { language: String::new(), update_check: true, autostart: true }
    }
}

pub fn load_settings(path: &std::path::Path) -> Settings {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Settings {
    load_settings(&state.settings_path)
}

#[tauri::command]
pub fn set_settings(state: State<'_, AppState>, settings: Settings) -> CmdResult<()> {
    let previous = load_settings(&state.settings_path);
    if let Some(d) = state.settings_path.parent() {
        std::fs::create_dir_all(d).map_err(e)?;
    }
    std::fs::write(&state.settings_path, serde_json::to_vec_pretty(&settings).map_err(e)?).map_err(e)?;
    if previous.autostart != settings.autostart {
        crate::autostart::apply(settings.autostart).map_err(|err| m!("err.autostart", err))?;
    }
    Ok(())
}

/// L'avvio automatico all'accesso è registrato nel sistema?
#[tauri::command]
pub fn autostart_status() -> bool {
    crate::autostart::is_registered()
}

/// Testi nella lingua corrente per menu dell'icona e richieste del sistema.
#[tauri::command]
pub fn set_ui_strings(state: State<'_, AppState>, strings: HashMap<String, String>) {
    for (id, item) in state.tray_items.lock().unwrap().iter() {
        if let Some(t) = strings.get(&format!("tray.{id}")) {
            let _ = item.set_text(t);
        }
    }
    crate::i18n::set_ui_strings(strings);
}

fn lang_dir(state: &AppState) -> PathBuf {
    state.data_dir.join("languages")
}

#[tauri::command]
pub fn list_languages(state: State<'_, AppState>) -> Vec<crate::languages::LanguageInfo> {
    crate::languages::list(&lang_dir(&state))
}

#[tauri::command]
pub fn install_language(state: State<'_, AppState>, xml: String) -> CmdResult<crate::languages::LanguageInfo> {
    crate::languages::install(&lang_dir(&state), &xml).map_err(e)
}

#[tauri::command]
pub fn remove_language(state: State<'_, AppState>, code: String) -> CmdResult<()> {
    crate::languages::remove(&lang_dir(&state), &code).map_err(e)
}

/// Salva un file di lingua (modello per i traduttori) nella cartella Download e la apre.
#[tauri::command]
pub fn export_language(app: AppHandle, code: String, xml: String) -> CmdResult<String> {
    use tauri::Manager;
    let safe: String = code.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(16).collect();
    let dir = app.path().download_dir().or_else(|_| app.path().home_dir()).map_err(e)?;
    let p = dir.join(format!("Kripta-lang-{safe}.xml"));
    std::fs::write(&p, xml).map_err(e)?;
    let _ = open_path(dir.display().to_string());
    Ok(p.display().to_string())
}

// ------------------------------------------------------------------ configurazione firmata

#[tauri::command]
pub fn config_info() -> crate::config::InstalledInfo {
    crate::config::installed_info()
}

fn read_config_file(path: &str) -> CmdResult<String> {
    let meta = std::fs::metadata(path).map_err(e)?;
    if meta.len() > kripta_core::provision::MAX_PACKAGE_BYTES as u64 {
        return Err(m!("err.cfg_too_big"));
    }
    std::fs::read_to_string(path).map_err(|_| m!("err.cfg_format"))
}

#[tauri::command]
pub fn inspect_config(path: String) -> CmdResult<crate::config::PackageInfo> {
    let data = read_config_file(&path)?;
    crate::config::inspect_package(data.as_bytes()).map_err(e)
}

/// Importa il file scelto dall'utente; dopo l'importazione riuscita il file viene cancellato
/// (sovrascrittura e rimozione, senza cestino) e la postazione si registra presso il server.
#[tauri::command]
pub async fn import_config(app: AppHandle, state: State<'_, AppState>, path: String) -> CmdResult<Value> {
    let _g = acquire(&state)?;
    let data = read_config_file(&path)?;
    let mut info = privileged(&app, Request::InstallConfig { data }).await?;
    // La cancellazione avviene come utente: il servizio privilegiato non cancella file scelti dall'interfaccia.
    let deleted = crate::util::secure_delete(std::path::Path::new(&path));
    info["deleted"] = json!(deleted.is_ok());
    info["delete_error"] = json!(deleted.err().map(|x| x.to_string()).unwrap_or_default());
    // Registrazione presso il server: la esegue il servizio privilegiato (chiave della postazione).
    let enrolled = match Config::load() {
        Ok(cfg) if cfg.is_v2() => privileged(&app, Request::ServerSync).await.map(|_| ()),
        Ok(_) => Ok(()),
        Err(x) => Err(format!("{x:#}")),
    };
    info["enrolled"] = json!(enrolled.is_ok());
    info["enroll_error"] = json!(enrolled.err().unwrap_or_default());
    Ok(info)
}

/// Passaggio a un altro server: verifica del file scelto (firma valida, anche se di un altro firmatario).
#[tauri::command]
pub fn inspect_config_replace(path: String) -> CmdResult<Value> {
    let data = read_config_file(&path)?;
    let info = crate::config::inspect_replacement(data.as_bytes()).map_err(e)?;
    let cur = crate::config::installed_info();
    let mut v = serde_json::to_value(&info).map_err(e)?;
    v["current_organization"] = json!(cur.organization);
    v["current_server"] = json!(cur.server_url);
    v["pending"] = json!(escrow_client::pending_count(&crate::company::pending_dir()));
    Ok(v)
}

/// Passaggio a un altro server: `kripta setup --replace-config` eseguito come amministratore con la
/// richiesta di autorizzazione del sistema a ogni uso (mai tramite il servizio privilegiato, che
/// accetta richieste da tutti gli utenti locali). Il file scelto viene copiato in una cartella privata
/// (il processo amministratore potrebbe non poter leggere Download/Scrivania) e, se il passaggio
/// riesce, cancellato dall'utente come nell'importazione.
#[tauri::command]
pub async fn replace_config(state: State<'_, AppState>, path: String, fingerprint: String) -> CmdResult<Value> {
    let _g = acquire(&state)?;
    let data = read_config_file(&path)?;
    let info = crate::config::inspect_replacement(data.as_bytes()).map_err(e)?;
    let norm = |s: &str| s.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_uppercase();
    if norm(&fingerprint) != norm(&info.fingerprint) {
        return Err(m!("err.replace_fp_mismatch"));
    }
    let dir = std::env::temp_dir().join(format!("kripta-replace-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir(&dir).map_err(e)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    let copy = dir.join("nuovo.kripta-config");
    let result = dir.join("esito.json");
    let out = (|| -> CmdResult<Value> {
        std::fs::write(&copy, data.as_bytes()).map_err(e)?;
        let args = vec![
            "setup".to_string(),
            "--replace-config".into(),
            copy.display().to_string(),
            "--fingerprint".into(),
            fingerprint.clone(),
            "--result-file".into(),
            result.display().to_string(),
        ];
        let prompt = crate::i18n::ui("auth.replace", "Kripta: passaggio a un altro server. Serve l'autorizzazione di un amministratore.");
        crate::util::run_self_elevated(&args, &prompt).map_err(e)?;
        let raw = std::fs::read(&result).map_err(|_| m!("err.auth_cancelled"))?;
        let v: Value = serde_json::from_slice(&raw).map_err(e)?;
        if v["ok"].as_bool() != Some(true) {
            return Err(v["error"].as_str().unwrap_or("errore").to_string());
        }
        Ok(v)
    })();
    if copy.exists() {
        let _ = crate::util::secure_delete(&copy);
    }
    let _ = std::fs::remove_dir_all(&dir);
    let mut v = out?;
    // il file originale lo cancella l'utente stesso (come nell'importazione)
    let deleted = crate::util::secure_delete(std::path::Path::new(&path));
    v["deleted"] = json!(deleted.is_ok());
    v["delete_error"] = json!(deleted.err().map(|x| x.to_string()).unwrap_or_default());
    Ok(v)
}

// ------------------------------------------------------------------ ruolo e server

#[tauri::command]
pub async fn set_role(app: AppHandle, state: State<'_, AppState>, role: String, mode: String) -> CmdResult<Value> {
    let _g = acquire(&state)?;
    privileged(&app, Request::SetRole { role, mode }).await
}

/// Disinstallazione: situazione (dati del server, keyfile non esportati, chiavi non consegnate).
#[tauri::command]
pub async fn uninstall_check(app: AppHandle) -> CmdResult<Value> {
    privileged(&app, Request::UninstallCheck).await
}

/// Disinstallazione completa: parte in un processo separato, poi l'interfaccia si chiude.
#[tauri::command]
pub async fn uninstall_start(app: AppHandle, delete_server_data: bool) -> CmdResult<()> {
    privileged(&app, Request::Uninstall { delete_server_data }).await?;
    let app2 = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        app2.exit(0);
    });
    Ok(())
}

#[tauri::command]
pub async fn setup_server(
    app: AppHandle,
    state: State<'_, AppState>,
    hosts: Vec<String>,
    port: u16,
    organization: String,
    admin_user: String,
    admin_password: String,
    storage: Option<kripta_escrow::db::StorageConfig>,
) -> CmdResult<Value> {
    let _g = acquire(&state)?;
    privileged(&app, Request::SetupServer { hosts, port, organization, admin_user, admin_password, storage }).await
}

/// Prova di connessione al database del cliente (dal wizard del server, prima di configurare).
#[tauri::command]
pub async fn test_storage(storage: kripta_escrow::db::StorageConfig) -> CmdResult<String> {
    kripta_escrow::db::Db::test(&storage).await.map_err(e)
}

/// Stato del server per l'app nel ruolo Server (dal file informativo pubblico, senza segreti).
#[tauri::command]
pub async fn server_status() -> CmdResult<Value> {
    let path = kripta_escrow::default_info_file();
    let mut info: Value = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| m!("err.server_info", path.display()))?;
    let port = info["port"].as_u64().unwrap_or(0) as u16;
    let pin = info["fingerprint"].as_str().unwrap_or("").to_string();
    // Il server risponde sulla porta locale con il certificato atteso?
    let probe = Config {
        format_version: 2,
        organization: String::new(),
        server_host: "127.0.0.1".into(),
        server_port: port,
        server_cert_sha256: pin,
        server_url: String::new(),
        enrollment_token: "-".into(),
        server_public_key: String::new(),
        full_wipe: true,
        veracrypt_path: String::new(),
        allow_insecure_http: false,
        ca_certificate: String::new(),
        veracrypt_update_check: false,
        veracrypt_release_api: String::new(),
        policy: None,
    };
    let running = escrow_client::hello(&probe).await;
    info["running"] = json!(running.is_ok());
    info["error"] = json!(running.err().map(|x| format!("{x:#}")).unwrap_or_default());
    info["service_installed"] = json!(kripta_escrow::service::is_installed());
    info["info_path"] = json!(path);
    Ok(info)
}

/// Apre la console di amministrazione nel browser.
#[tauri::command]
pub fn open_console(port: u16) -> CmdResult<()> {
    open_path(format!("https://localhost:{port}/"))
}

/// Salva un testo (es. la chiave di ripristino personale) nel file scelto dall'utente.
#[tauri::command]
pub fn save_text_file(path: String, text: String) -> CmdResult<()> {
    std::fs::write(&path, text).map_err(e)
}

// ------------------------------------------------------------------ VeraCrypt: installazione e aggiornamenti

#[derive(Serialize)]
pub struct SetupStatus {
    veracrypt: crate::veracrypt::VeraCryptInfo,
    /// macOS: serve FUSE-T o macFUSE.
    fuse_needed: bool,
    fuse_ok: bool,
    /// Versione inclusa nel pacchetto ("" se il pacchetto non contiene installer adatti).
    bundled_version: String,
    latest_version: String,
    latest_checked_unix: u64,
    latest_error: String,
    update_check: bool,
    update_available: bool,
    /// Sorgente consigliata per installare/aggiornare: "bundled", "download" o "".
    source: String,
    /// Pacchetti adatti a questo computer (vuoto = sistema non supportato dall'installazione automatica).
    targets: Vec<String>,
}

pub fn update_check_enabled(state: &AppState) -> (bool, String) {
    let cfg = Config::load().ok();
    let company = cfg.as_ref().map(|c| c.veracrypt_update_check).unwrap_or(true);
    let api = cfg.map(|c| c.veracrypt_release_api).unwrap_or_default();
    (company && load_settings(&state.settings_path).update_check, api)
}

fn setup_status_now(state: &AppState) -> SetupStatus {
    let cfg = Config::load().ok();
    let vc = crate::veracrypt::info(cfg.as_ref().map(|c| c.veracrypt_path.as_str()).unwrap_or(""));
    #[cfg(target_os = "macos")]
    let (fuse_needed, fuse_ok) = {
        let (a, b) = crate::vcsetup::fuse_status();
        (true, a || b)
    };
    #[cfg(not(target_os = "macos"))]
    let (fuse_needed, fuse_ok) = (false, true);
    let targets = crate::vcsetup::targets();
    let bundled_version = crate::vcsetup::bundled()
        .filter(|(_, m)| m.files.iter().any(|f| f.component == "veracrypt" && targets.contains(&f.target)))
        .map(|(_, m)| m.veracrypt_version)
        .unwrap_or_default();
    let latest = state.latest.lock().unwrap().clone();
    let latest_version = latest.release.as_ref().map(|r| r.version.clone()).unwrap_or_default();
    let (update_check, _) = update_check_enabled(state);
    let best_available = if crate::vcsetup::newer(&latest_version, &bundled_version) { &latest_version } else { &bundled_version };
    let needs_install = !vc.found || !fuse_ok;
    let update_available = vc.found && crate::vcsetup::newer(best_available, &vc.version);
    let source = if (needs_install || update_available) && !targets.is_empty() {
        if !bundled_version.is_empty() && !crate::vcsetup::newer(&latest_version, &bundled_version) {
            "bundled"
        } else if !latest_version.is_empty() {
            "download"
        } else if !bundled_version.is_empty() {
            "bundled"
        } else {
            ""
        }
    } else {
        ""
    };
    SetupStatus {
        veracrypt: vc,
        fuse_needed,
        fuse_ok,
        bundled_version,
        latest_version,
        latest_checked_unix: latest.checked_unix,
        latest_error: latest.error,
        update_check,
        update_available,
        source: source.into(),
        targets,
    }
}

#[tauri::command]
pub fn setup_status(state: State<'_, AppState>) -> SetupStatus {
    setup_status_now(&state)
}

/// Legge l'ultima versione pubblicata di VeraCrypt (all'avvio, ogni 24 ore o su richiesta).
pub async fn refresh_latest(state: &AppState, api: &str) {
    let r = crate::vcsetup::latest_release(api).await;
    let mut l = state.latest.lock().unwrap();
    l.checked_unix = crate::util::now_unix();
    match r {
        Ok(rel) => {
            l.release = Some(rel);
            l.error.clear();
        }
        Err(err) => l.error = e(err),
    }
}

#[tauri::command]
pub async fn check_updates(state: State<'_, AppState>) -> CmdResult<SetupStatus> {
    let (_, api) = update_check_enabled(&state);
    refresh_latest(&state, &api).await;
    Ok(setup_status_now(&state))
}

#[tauri::command]
pub async fn install_veracrypt(app: AppHandle, state: State<'_, AppState>, source: String) -> CmdResult<Value> {
    let _g = acquire(&state)?;
    let st = setup_status_now(&state);
    // Non aggiornare il driver con volumi aperti.
    if st.veracrypt.found && !state.unlocked.lock().unwrap().is_empty() {
        return Err(m!("err.vc_update_mounted"));
    }
    let (installer, sums, sig) = if source == "download" {
        let rel = state.latest.lock().unwrap().release.clone().ok_or(m!("err.vc_release"))?;
        let app2 = app.clone();
        let progress = move |pct: f64, detail: String| {
            let _ = app2.emit("op-progress", json!({ "phase": "download", "pct": pct, "detail": detail }));
        };
        let d = crate::vcsetup::download(&rel, &state.data_dir.join("downloads"), &progress).await.map_err(e)?;
        use base64::Engine;
        (d.installer.display().to_string(), d.sums, base64::engine::general_purpose::STANDARD.encode(d.sums_sig))
    } else {
        (String::new(), String::new(), String::new())
    };
    let r = privileged(&app, Request::InstallVeraCrypt { installer: installer.clone(), sums, sums_sig: sig }).await;
    if !installer.is_empty() {
        let _ = std::fs::remove_file(&installer);
    }
    let _ = app.emit("setup-changed", ());
    r
}

// ------------------------------------------------------------------ aggiornamenti di Kripta

/// Stato degli aggiornamenti per l'interfaccia. `force`: nuovo controllo anche se recente.
#[tauri::command]
pub async fn app_update_status(state: State<'_, AppState>, force: bool, lang: String) -> CmdResult<Value> {
    use kripta_escrow::update as up;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let cached = state.app_update.lock().unwrap().clone();
    let c = match cached {
        Some(c) if !force && c.error.is_empty() && now - c.checked_unix < 6 * 3600 => c,
        _ => {
            let c = up::check(&lang).await;
            *state.app_update.lock().unwrap() = Some(c.clone());
            c
        }
    };
    let (mode, enterprise, server, inst, appimage) = tauri::async_runtime::spawn_blocking(|| {
        let (m, ent) = crate::appupdate::mode();
        let server = crate::role::load().is_some_and(|r| r.role == crate::role::Role::Server);
        let inst = up::InstallState::load(&crate::appupdate::dir()).unwrap_or_default();
        let appimage = matches!(up::detect(), Some(up::Method::AppImage(_)));
        (m, ent, server, inst, appimage)
    })
    .await
    .map_err(e)?;
    Ok(json!({
        "check": c,
        "mode": mode,
        "locked": enterprise,
        "server": server,
        "appimage": appimage,
        "installing": { "version": inst.version, "status": inst.status(), "started_unix": inst.started_unix },
    }))
}

/// Scarica, verifica e installa l'ultima versione; poi Kripta si riavvia.
#[tauri::command]
pub async fn app_update_install(app: AppHandle, state: State<'_, AppState>) -> CmdResult<Value> {
    use kripta_escrow::update as up;
    let _g = acquire(&state)?;
    if let Some(method @ up::Method::AppImage(_)) = up::detect() {
        // AppImage dell'utente: nessun privilegio, il file viene sostituito direttamente.
        let dir = crate::appupdate::dirs_user().ok_or_else(|| "HOME".to_string())?;
        let app2 = app.clone();
        let v = up::install(&method, &dir, &move |got, total| {
            let pct = if total > 0 { got as f64 * 100.0 / total as f64 } else { 0.0 };
            let _ = app2.emit("op-progress", json!({ "phase": "download", "pct": pct, "detail": "" }));
        })
        .await
        .map_err(e)?;
        if let up::Method::AppImage(path) = method {
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(2));
                let _ = crate::util::command(&path.to_string_lossy()).args(["--after-update", &std::process::id().to_string()]).spawn();
                std::process::exit(0);
            });
        }
        return Ok(json!({ "version": v }));
    }
    let r = privileged(&app, Request::UpdateInstall).await?;
    if let Some(v) = r.get("version").and_then(|v| v.as_str()) {
        crate::appupdate::relaunch_when_installed(v.to_string());
    }
    Ok(r)
}

/// Uso personale: installazione automatica sì/no (criteri personali, applicati dal servizio).
#[tauri::command]
pub async fn app_update_set_auto(app: AppHandle, state: State<'_, AppState>, on: bool) -> CmdResult<Value> {
    use kripta_core::policy::ClientUpdates;
    let _g = acquire(&state)?;
    let mut p = tauri::async_runtime::spawn_blocking(crate::config::effective_policy).await.map_err(e)?;
    if p.locked {
        return Err(m!("err.upd_managed"));
    }
    p.policy.client_updates = if on { ClientUpdates::Auto } else { ClientUpdates::Notify };
    let r = privileged(&app, Request::SetPersonalPolicy { policy: p.policy }).await;
    let _ = app.emit("policy-changed", ());
    r
}

// ------------------------------------------------------------------ protezione USB

#[derive(Serialize)]
pub struct Protection {
    effective: crate::config::EffectivePolicy,
    items: Vec<crate::protect::Item>,
    /// Motore antivirus disponibile ("" = solo controlli euristici).
    engine: String,
    os: String,
}

#[tauri::command]
pub async fn protection_status() -> Protection {
    tauri::async_runtime::spawn_blocking(|| {
        let effective = crate::config::effective_policy();
        let items = crate::protect::status(&effective.policy);
        Protection { effective, items, engine: crate::scan::engine_name(), os: crate::util::os_name().into() }
    })
    .await
    .unwrap_or_else(|_| Protection {
        effective: crate::config::effective_policy(),
        items: vec![],
        engine: String::new(),
        os: crate::util::os_name().into(),
    })
}

/// Criteri scelti dall'utente (uso personale): salvati e applicati dal processo privilegiato.
#[tauri::command]
pub async fn set_personal_policy(app: AppHandle, state: State<'_, AppState>, policy: kripta_core::policy::Policy) -> CmdResult<Value> {
    let _g = acquire(&state)?;
    privileged(&app, Request::SetPersonalPolicy { policy }).await
}

/// Controllo manuale di un'unità montata.
#[tauri::command]
pub fn scan_path(app: AppHandle, path: String, label: String) {
    spawn_scan(&app, path, label, "manual");
}

#[tauri::command]
pub fn eject_path(path: String) -> CmdResult<()> {
    crate::scan::eject(&path).map_err(e)
}

/// Controllo in background con eventi `scan-started` / `scan-result`; con una minaccia e il criterio
/// «espelli» l'unità viene espulsa. Le postazioni aziendali segnalano minacce e avvisi al server.
pub fn spawn_scan(app: &AppHandle, mount: String, label: String, trigger: &'static str) {
    let app = app.clone();
    std::thread::spawn(move || {
        let eff = crate::config::effective_policy();
        if eff.source == "none" || (!eff.policy.av_scan && trigger != "manual") {
            return;
        }
        let _ = app.emit("scan-started", json!({ "mount": mount, "label": label }));
        let report = crate::scan::scan(std::path::Path::new(&mount), true);
        let eject = !report.threats.is_empty() && eff.policy.av_action == kripta_core::policy::AvAction::Eject && trigger != "unlock";
        let ejected = eject && crate::scan::eject(&mount).is_ok();
        if !report.threats.is_empty() || !report.warnings.is_empty() {
            crate::show_main(&app);
        }
        let _ = app.emit(
            "scan-result",
            json!({ "mount": mount, "label": label, "report": report, "ejected": ejected, "action": eff.policy.av_action, "trigger": trigger }),
        );
        if eff.locked && (!report.threats.is_empty() || !report.warnings.is_empty()) {
            let detail = format!(
                "unità {label} ({mount}): {} minacce, {} avvisi{}; motore {}{}",
                report.threats.len(),
                report.warnings.len(),
                if ejected { ", espulsa" } else { "" },
                if report.engine.is_empty() { "assente" } else { &report.engine },
                report.threats.iter().chain(&report.warnings).take(10).map(|f| format!("\n- {} ({})", f.path, crate::i18n::marker_text(&f.reason))).collect::<String>()
            );
            let kind = if report.threats.is_empty() { "av-scan" } else { "av-detection" };
            if service_available() {
                let _ = run_privileged(&Request::Report { kind: kind.into(), detail }, &|_, _, _| {});
            }
        }
    });
}

/// Postazione aziendale: chiede al servizio di sincronizzarsi con il server (registrazione, coda
/// delle chiavi, criteri firmati). Lo fa anche il servizio da solo ogni 10 minuti.
pub async fn sync_policy(app: &AppHandle) {
    if !crate::role::load().is_some_and(|r| r.is_enterprise()) || !service_available() {
        return;
    }
    let state = app.state::<AppState>();
    migrate_user_queue(app, &state).await;
    if let Ok(v) = privileged(app, Request::ServerSync).await {
        if v["policy_changed"].as_bool() == Some(true) {
            let _ = app.emit("policy-changed", ());
        }
        let _ = app.emit("server-synced", ());
    }
}

#[cfg(test)]
mod qr_tests {
    /// QR della chiave di ripristino; con KRIPTA_QR_OUT scrive l'esempio per le schermate del manuale.
    #[test]
    fn qr_svg_renders() {
        let key = "482913-057316-940275-318462-907153-824690-173548-206915";
        let svg = super::qr_svg(key.into()).unwrap();
        assert!(svg.starts_with("<svg") && svg.contains("#0b1f3a"));
        if let Ok(p) = std::env::var("KRIPTA_QR_OUT") {
            std::fs::write(p, svg).unwrap();
        }
    }
}

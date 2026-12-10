//! Aggiornamenti automatici di Kripta: controllo, download verificato e installazione.
//!
//! Usato da tutte le forme di Kripta:
//! * app desktop (client e server): il servizio privilegiato (o il servizio del server) scarica il
//!   pacchetto della piattaforma, ne verifica firma, versione e SHA-256 e lancia l'installer in un
//!   processo **separato**, che sopravvive all'arresto dei servizi di Kripta durante l'installazione;
//! * Kripta Server per Raspberry Pi (`kripta-escrow`): pacchetto `.deb` via `dpkg`, oppure, se il
//!   binario è stato installato a mano, sostituzione del solo eseguibile e riavvio del servizio.
//!
//! L'elenco dei rilasci è firmato con la chiave dei rilasci (vedi `kripta_core::update`).

use anyhow::{bail, Context, Result};
use kripta_core::update::{self as ku, kind, Manifest, Package};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const MANIFEST_URL: &str = "https://kripta.bytenooks.com/update/kripta.json";
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");
/// Intervallo dei controlli automatici.
pub const CHECK_EVERY_SECS: i64 = 24 * 3600;
/// Oltre questo tempo un'installazione avviata e non conclusa si considera fallita.
pub const INSTALL_TIMEOUT_SECS: i64 = 20 * 60;

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Indirizzo dell'elenco (variabile `KRIPTA_UPDATE_URL` solo per le prove: la firma resta obbligatoria).
pub fn manifest_url() -> String {
    std::env::var("KRIPTA_UPDATE_URL").ok().filter(|u| u.starts_with("https://") || u.starts_with("file://")).unwrap_or_else(|| MANIFEST_URL.into())
}

// ------------------------------------------------------------------ come è installata questa copia

/// Metodo d'installazione dell'eseguibile in uso.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Method {
    MacPkg,
    WindowsNsis,
    Deb,
    Rpm,
    /// File AppImage (sostituito dall'utente stesso, senza privilegi).
    AppImage(PathBuf),
    /// Kripta Server per Raspberry Pi installato con il pacchetto.
    ServerDeb,
    /// Kripta Server per Raspberry Pi copiato a mano: si sostituisce l'eseguibile.
    ServerBinary(PathBuf),
}

impl Method {
    pub fn kind(&self) -> &'static str {
        match self {
            Method::MacPkg => kind::MACOS_PKG,
            Method::WindowsNsis => kind::WINDOWS_NSIS,
            Method::Deb => kind::LINUX_DEB_AMD64,
            Method::Rpm => kind::LINUX_RPM_X86_64,
            Method::AppImage(_) => kind::LINUX_APPIMAGE_AMD64,
            Method::ServerDeb | Method::ServerBinary(_) => kind::SERVER_DEB_ARM64,
        }
    }
    /// Installazione con privilegi di amministratore (tutto tranne l'AppImage).
    pub fn needs_admin(&self) -> bool {
        !matches!(self, Method::AppImage(_))
    }
}

#[cfg(target_os = "linux")]
fn quiet_ok(cmd: &str, args: &[&str]) -> bool {
    std::process::Command::new(cmd)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Rileva come è stata installata la copia in esecuzione (`None`: aggiornamento automatico non
/// disponibile, ad esempio un eseguibile compilato in proprio o un .exe portatile).
pub fn detect() -> Option<Method> {
    let exe = std::env::current_exe().ok()?;
    let exe = exe.canonicalize().unwrap_or(exe);
    detect_for(&exe)
}

#[allow(unused_variables)]
pub fn detect_for(exe: &Path) -> Option<Method> {
    #[cfg(target_os = "macos")]
    {
        return exe.to_string_lossy().contains(".app/Contents/MacOS/").then_some(Method::MacPkg);
    }
    #[cfg(windows)]
    {
        // L'installer NSIS mette il programma di disinstallazione accanto all'eseguibile.
        return exe.parent().is_some_and(|d| d.join("uninstall.exe").exists()).then_some(Method::WindowsNsis);
    }
    #[cfg(target_os = "linux")]
    {
        let name = exe.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let s = exe.to_string_lossy().to_string();
        if name == "kripta-escrow" {
            if !cfg!(target_arch = "aarch64") {
                return None;
            }
            if quiet_ok("dpkg", &["-S", &s]) {
                return Some(Method::ServerDeb);
            }
            return quiet_ok("dpkg-deb", &["--version"]).then(|| Method::ServerBinary(exe.to_path_buf()));
        }
        if let Some(a) = std::env::var_os("APPIMAGE") {
            return cfg!(target_arch = "x86_64").then(|| Method::AppImage(PathBuf::from(a)));
        }
        if !cfg!(target_arch = "x86_64") {
            return None;
        }
        if quiet_ok("dpkg", &["-S", &s]) {
            return Some(Method::Deb);
        }
        if quiet_ok("rpm", &["-qf", &s]) {
            return Some(Method::Rpm);
        }
        return None;
    }
    #[allow(unreachable_code)]
    None
}

// ------------------------------------------------------------------ controllo

fn http() -> Result<reqwest::Client> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Ok(reqwest::Client::builder()
        .user_agent(concat!("Kripta/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(std::time::Duration::from_secs(15))
        .https_only(true)
        .build()?)
}

/// Scarica e verifica l'elenco dei rilasci.
pub async fn fetch_manifest() -> Result<Manifest> {
    let url = manifest_url();
    let (json, sig) = if let Some(path) = url.strip_prefix("file://") {
        (std::fs::read(path)?, std::fs::read_to_string(format!("{path}.sig"))?)
    } else {
        let c = http()?;
        let get = |u: String| {
            let c = c.clone();
            async move { anyhow::Ok(c.get(u).send().await?.error_for_status()?.bytes().await?.to_vec()) }
        };
        // `?t=` evita copie vecchie nelle cache intermedie.
        let t = now() / 300;
        let json = get(format!("{url}?t={t}")).await.context("⟦err.upd_unreachable⟧")?;
        let sig = get(format!("{url}.sig?t={t}")).await.context("⟦err.upd_unreachable⟧")?;
        (json, String::from_utf8_lossy(&sig).to_string())
    };
    Ok(ku::verify(&json, &sig)?)
}

/// Esito di un controllo, mostrato da app, console e riga di comando.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Check {
    pub current: String,
    pub latest: String,
    pub date: String,
    pub notes: String,
    /// Versione più recente pubblicata per questa piattaforma.
    pub available: bool,
    /// Questa copia si può aggiornare da sola (metodo d'installazione riconosciuto).
    pub supported: bool,
    pub kind: String,
    pub size: u64,
    pub checked_unix: i64,
    pub error: String,
}

pub fn check_from(m: &Manifest, method: Option<&Method>, lang: &str) -> Check {
    let pkg = method.and_then(|me| m.packages.get(me.kind()));
    Check {
        current: CURRENT.into(),
        latest: m.version.clone(),
        date: m.date.clone(),
        notes: m.notes_for(lang),
        available: ku::newer(&m.version, CURRENT),
        supported: pkg.is_some(),
        kind: method.map(|me| me.kind().to_string()).unwrap_or_default(),
        size: pkg.map(|p| p.size).unwrap_or(0),
        checked_unix: now(),
        error: String::new(),
    }
}

/// Controlla se c'è una versione più recente (gli errori finiscono in `error`).
pub async fn check(lang: &str) -> Check {
    let method = detect();
    match fetch_manifest().await {
        Ok(m) => check_from(&m, method.as_ref(), lang),
        Err(e) => Check {
            current: CURRENT.into(),
            supported: method.is_some(),
            kind: method.map(|me| me.kind().to_string()).unwrap_or_default(),
            checked_unix: now(),
            error: format!("{e:#}"),
            ..Default::default()
        },
    }
}

// ------------------------------------------------------------------ download

/// Cartella dei download: modificabile solo dal proprietario (root / SYSTEM e Administrators),
/// leggibile dagli utenti (l'app mostra lo stato dell'installazione). Una cartella preesistente di
/// un altro proprietario viene ricreata.
pub fn prepare_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if let Ok(md) = std::fs::symlink_metadata(dir) {
            if !md.is_dir() || md.uid() != unsafe { libc::geteuid() } {
                let _ = std::fs::remove_dir_all(dir);
                let _ = std::fs::remove_file(dir);
            }
        }
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(windows)]
    {
        std::fs::create_dir_all(dir)?;
        // Niente ereditarietà da ProgramData (dove gli utenti possono creare file): SYSTEM e
        // Administrators controllo completo, utenti solo lettura (SID, indipendenti dalla lingua).
        let d = dir.display().to_string();
        let out = std::process::Command::new("icacls")
            .args([&d, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX"])
            .output()?;
        if !out.status.success() {
            bail!("icacls: {}", String::from_utf8_lossy(&out.stderr));
        }
    }
    Ok(())
}

/// Scarica il pacchetto in `dir` e ne verifica dimensione e SHA-256. `progress(scaricati, totale)`.
pub async fn download<P: Fn(u64, u64)>(pkg: &Package, dir: &Path, progress: &P) -> Result<PathBuf> {
    prepare_dir(dir)?;
    // Si riparte sempre da una cartella vuota (salvo lo stato): nessun file preesistente, che
    // potrebbe avere altri proprietari o permessi, viene riusato.
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.file_name() != "state.json" {
                let p = e.path();
                let _ = if p.is_dir() { std::fs::remove_dir_all(&p) } else { std::fs::remove_file(&p) };
            }
        }
    }
    let dest = dir.join(&pkg.file);
    let part = dir.join(format!("{}.part", pkg.file));
    let mut f = std::fs::File::create(&part)?;
    let mut hasher = Sha256::new();
    let mut got: u64 = 0;
    if let Some(path) = pkg.url.strip_prefix("file://") {
        let data = std::fs::read(path)?;
        std::io::Write::write_all(&mut f, &data)?;
        hasher.update(&data);
        got = data.len() as u64;
    } else {
        let mut resp = http()?.get(&pkg.url).send().await?.error_for_status().context("⟦err.upd_unreachable⟧")?;
        while let Some(chunk) = resp.chunk().await? {
            got += chunk.len() as u64;
            if got > pkg.size {
                bail!("⟦err.upd_corrupt⟧");
            }
            std::io::Write::write_all(&mut f, &chunk)?;
            hasher.update(&chunk);
            progress(got, pkg.size);
        }
    }
    std::io::Write::flush(&mut f)?;
    drop(f);
    if got != pkg.size || hex::encode(hasher.finalize()) != pkg.sha256.to_lowercase() {
        let _ = std::fs::remove_file(&part);
        bail!("⟦err.upd_corrupt⟧");
    }
    std::fs::rename(&part, &dest)?;
    Ok(dest)
}

pub fn sha256_file(p: &Path) -> Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(hex::encode(h.finalize()))
}

// ------------------------------------------------------------------ stato dell'ultima installazione

/// Installazione avviata (file `state.json` nella cartella dei download).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InstallState {
    pub version: String,
    pub started_unix: i64,
    pub kind: String,
}

impl InstallState {
    pub fn load(dir: &Path) -> Option<Self> {
        serde_json::from_slice(&std::fs::read(dir.join("state.json")).ok()?).ok()
    }
    fn save(&self, dir: &Path) {
        let _ = std::fs::write(dir.join("state.json"), serde_json::to_vec(self).unwrap_or_default());
    }
    /// "running" (in corso), "failed" (non conclusa nel tempo massimo) o "" (nessuna / conclusa).
    pub fn status(&self) -> &'static str {
        if !ku::newer(&self.version, CURRENT) {
            ""
        } else if now() - self.started_unix < INSTALL_TIMEOUT_SECS {
            "running"
        } else {
            "failed"
        }
    }
}

/// Registro dell'installer (macOS, Linux senza systemd) nella cartella dei download.
pub fn log_path(dir: &Path) -> PathBuf {
    dir.join("install.log")
}

// ------------------------------------------------------------------ installazione

/// Scarica, verifica e avvia l'installazione dell'ultima versione. Restituisce la versione.
/// `dir`: cartella privata dei download. L'installer gira in un processo separato: al ritorno
/// l'installazione è **avviata**; i servizi di Kripta vengono riavviati dall'installer stesso.
pub async fn install<P: Fn(u64, u64)>(method: &Method, dir: &Path, progress: &P) -> Result<String> {
    let m = fetch_manifest().await?;
    if !ku::newer(&m.version, CURRENT) {
        bail!("⟦err.upd_none⟧");
    }
    if let Some(st) = InstallState::load(dir) {
        if st.version == m.version && st.status() == "running" {
            bail!("⟦err.upd_running⟧");
        }
    }
    let pkg = m.packages.get(method.kind()).ok_or(ku::UpdateError::NoPackage)?;
    let file = download(pkg, dir, progress).await?;
    apply(method, &file, dir)?;
    InstallState { version: m.version.clone(), started_unix: now(), kind: method.kind().into() }.save(dir);
    Ok(m.version)
}

/// Lancia l'installer del pacchetto già verificato `file`.
pub fn apply(method: &Method, file: &Path, dir: &Path) -> Result<()> {
    let f = file.to_string_lossy().to_string();
    let log = log_path(dir).to_string_lossy().to_string();
    match method {
        Method::AppImage(target) => replace_appimage(file, target),
        #[cfg(target_os = "macos")]
        Method::MacPkg => mac_spawn(dir, &["/bin/sh", "-c", "/usr/sbin/installer -pkg \"$0\" -target / >>\"$1\" 2>&1", &f, &log]),
        #[cfg(windows)]
        Method::WindowsNsis => win_spawn(file),
        #[cfg(target_os = "linux")]
        Method::Deb | Method::ServerDeb => linux_spawn(
            "export DEBIAN_FRONTEND=noninteractive; if command -v apt-get >/dev/null 2>&1; then apt-get install -y \"$0\"; else dpkg -i \"$0\"; fi >>\"$1\" 2>&1",
            &[&f, &log],
            &log,
        ),
        #[cfg(target_os = "linux")]
        Method::Rpm => linux_spawn(
            "if command -v dnf >/dev/null 2>&1; then dnf install -y \"$0\"; elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive install --allow-unsigned-rpm \"$0\"; else rpm -U \"$0\"; fi >>\"$1\" 2>&1",
            &[&f, &log],
            &log,
        ),
        #[cfg(target_os = "linux")]
        Method::ServerBinary(exe) => {
            let e = exe.to_string_lossy().to_string();
            linux_spawn(
                "T=$(mktemp -d) && dpkg-deb -x \"$0\" \"$T\" && install -m 0755 \"$T/usr/bin/kripta-escrow\" \"$2.new\" && mv -f \"$2.new\" \"$2\"; R=$?; rm -rf \"$T\"; \
                 [ $R -eq 0 ] && systemctl restart kripta-server.service; exit $R",
                &[&f, &log, &e],
                &log,
            )
        }
        #[allow(unreachable_patterns)]
        _ => bail!("⟦err.upd_unsupported⟧"),
    }
}

/// AppImage: il nuovo file prende il posto del vecchio con una rinomina atomica nella stessa cartella.
fn replace_appimage(file: &Path, target: &Path) -> Result<()> {
    let tmp = target.with_extension("AppImage.new");
    std::fs::copy(file, &tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&tmp, target)?;
    let _ = std::fs::remove_file(file);
    Ok(())
}

/// macOS: job launchd temporaneo (definito nella cartella privata, quindi non ricaricato al
/// riavvio): l'installer sopravvive al ricaricamento dei servizi fatto dallo script postinstall.
#[cfg(target_os = "macos")]
fn mac_spawn(dir: &Path, argv: &[&str]) -> Result<()> {
    const LABEL: &str = "com.kripta.update";
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let args: String = argv.iter().map(|a| format!("    <string>{}</string>\n", esc(a))).collect();
    let plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>\n  <key>Label</key><string>{LABEL}</string>\n  <key>ProgramArguments</key>\n  <array>\n{args}  </array>\n\
         \x20 <key>RunAtLoad</key><true/>\n  <key>AbandonProcessGroup</key><true/>\n</dict></plist>\n"
    );
    let path = dir.join(format!("{LABEL}.plist"));
    std::fs::write(&path, plist)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
    }
    let _ = std::process::Command::new("launchctl").args(["bootout", &format!("system/{LABEL}")]).output();
    let out = std::process::Command::new("launchctl").args(["bootstrap", "system", &path.to_string_lossy()]).output()?;
    if !out.status.success() {
        bail!("launchctl bootstrap: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

/// Linux: unità systemd transitoria (fuori dalla sandbox e dal gruppo di processi del servizio
/// chiamante, che l'installazione riavvia); senza systemd, processo in una nuova sessione.
#[cfg(target_os = "linux")]
fn linux_spawn(script: &str, args: &[&str], log: &str) -> Result<()> {
    use std::process::{Command, Stdio};
    if Path::new("/run/systemd/system").exists() && quiet_ok("systemd-run", &["--version"]) {
        let unit = format!("kripta-update-{}", now());
        let out = Command::new("systemd-run")
            .args(["--unit", &unit, "--collect", "--quiet", "--no-block", "/bin/sh", "-c", script])
            .args(args)
            .output()?;
        if !out.status.success() {
            bail!("systemd-run: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        return Ok(());
    }
    use std::os::unix::process::CommandExt;
    let logf = std::fs::OpenOptions::new().create(true).append(true).open(log)?;
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c").arg(script).args(args).stdin(Stdio::null()).stdout(logf.try_clone()?).stderr(logf);
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    cmd.spawn()?;
    Ok(())
}

/// Windows: installer NSIS silenzioso in modalità aggiornamento, staccato dal servizio chiamante
/// (che l'installer ferma per sostituire i file).
#[cfg(windows)]
fn win_spawn(file: &Path) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    let base = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    let run = |flags: u32| std::process::Command::new(file).args(["/S", "/UPDATE"]).creation_flags(flags).spawn();
    run(base | CREATE_BREAKAWAY_FROM_JOB).or_else(|_| run(base))?;
    Ok(())
}

// ------------------------------------------------------------------ riga di comando

/// Testo italiano dei messaggi di questo modulo (console del server e riga di comando, che non
/// hanno i file di lingua dell'app).
pub fn plain(msg: &str) -> String {
    const T: &[(&str, &str)] = &[
        ("err.upd_unreachable", "sito degli aggiornamenti non raggiungibile"),
        ("err.upd_signature", "firma dell'elenco degli aggiornamenti non valida"),
        ("err.upd_format", "elenco degli aggiornamenti non valido"),
        ("err.upd_no_package", "nessun pacchetto pubblicato per questa piattaforma"),
        ("err.upd_corrupt", "pacchetto scaricato danneggiato o alterato (hash diverso): installazione annullata"),
        ("err.upd_none", "nessuna versione più recente disponibile"),
        ("err.upd_running", "installazione già in corso"),
        ("err.upd_unsupported", "questa installazione di Kripta non si aggiorna da sola: scaricare il pacchetto da https://kripta.bytenooks.com"),
    ];
    let mut out = msg.to_string();
    for (k, v) in T {
        out = out.replace(&format!("⟦{k}⟧"), v);
    }
    out
}

/// `update --check | --install [--yes]` (stessa sintassi per `kripta`, `kripta server` e `kripta-escrow`).
pub fn cli(args: &[String], dir: &Path) -> Result<()> {
    cli_inner(args, dir).map_err(|e| anyhow::anyhow!(plain(&format!("{e:#}"))))
}

fn cli_inner(args: &[String], dir: &Path) -> Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let c = rt.block_on(check("it"));
    if !c.error.is_empty() {
        bail!("controllo degli aggiornamenti non riuscito: {}", plain(&c.error));
    }
    println!("Versione in uso: {}", c.current);
    println!("Ultima versione: {} ({})", c.latest, c.date);
    if !c.available {
        println!("Kripta è aggiornato.");
        return Ok(());
    }
    if !c.notes.is_empty() {
        println!("Novità: {}", c.notes);
    }
    let method = detect();
    if !args.iter().any(|a| a == "--install") {
        match &method {
            Some(_) if c.supported => println!("Per installarla: update --install"),
            _ => println!("Questa copia non si aggiorna da sola: scaricare il pacchetto da https://kripta.bytenooks.com"),
        }
        return Ok(());
    }
    let Some(method) = method.filter(|_| c.supported) else { bail!("⟦err.upd_unsupported⟧") };
    if !args.iter().any(|a| a == "--yes") {
        use std::io::{BufRead, Write};
        print!("Installare Kripta {} ora? I servizi di Kripta verranno riavviati. [s/N] ", c.latest);
        std::io::stdout().flush()?;
        let mut l = String::new();
        std::io::stdin().lock().read_line(&mut l)?;
        if !matches!(l.trim().to_lowercase().as_str(), "s" | "si" | "sì" | "y" | "yes") {
            println!("Annullato.");
            return Ok(());
        }
    }
    let last = std::sync::atomic::AtomicU64::new(0);
    let v = rt.block_on(install(&method, dir, &|got, total| {
        let pct = if total > 0 { got * 100 / total } else { 0 };
        if pct / 10 != last.swap(pct, std::sync::atomic::Ordering::Relaxed) / 10 {
            eprintln!("  download {pct}%");
        }
    }))?;
    println!("Installazione di Kripta {v} avviata: i servizi di Kripta ripartono da soli fra poco.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_and_state() {
        let mut packages = std::collections::BTreeMap::new();
        packages.insert(kind::MACOS_PKG.into(), Package { file: "K.pkg".into(), url: "https://x/K.pkg".into(), size: 7, sha256: "0".repeat(64) });
        let m = Manifest { format: ku::FORMAT.into(), version: "99.0.0".into(), date: "2099-01-01".into(), notes: Default::default(), packages };
        let c = check_from(&m, Some(&Method::MacPkg), "it");
        assert!(c.available && c.supported && c.size == 7);
        let c = check_from(&m, Some(&Method::Deb), "it");
        assert!(c.available && !c.supported);
        let c = check_from(&m, None, "it");
        assert!(!c.supported && c.kind.is_empty());
        let st = InstallState { version: "99.0.0".into(), started_unix: now(), kind: String::new() };
        assert_eq!(st.status(), "running");
        let st = InstallState { started_unix: now() - INSTALL_TIMEOUT_SECS - 1, ..st };
        assert_eq!(st.status(), "failed");
        let st = InstallState { version: CURRENT.into(), ..st };
        assert_eq!(st.status(), "");
    }

    #[test]
    fn download_verifies_hash() {
        let dir = std::env::temp_dir().join(format!("kripta-upd-test-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.bin");
        std::fs::write(&src, b"contenuto").unwrap();
        let good = Package { file: "Kripta-x.pkg".into(), url: format!("file://{}", src.display()), size: 9, sha256: sha256_file(&src).unwrap() };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let out = rt.block_on(download(&good, &dir.join("dl"), &|_, _| {})).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"contenuto");
        let bad = Package { sha256: "1".repeat(64), file: "Kripta-y.pkg".into(), ..good };
        assert!(rt.block_on(download(&bad, &dir.join("dl"), &|_, _| {})).is_err());
        assert!(!dir.join("dl/Kripta-y.pkg").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

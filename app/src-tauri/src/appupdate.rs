//! Aggiornamenti di Kripta sulla postazione (vedi `kripta_escrow::update`).
//!
//! * **Personale:** avviso nell'app e installazione con un clic; l'installazione automatica si
//!   attiva dalle Impostazioni (campo `client_updates` dei criteri personali).
//! * **Aziendale:** decide il server con i criteri firmati: avviso, automatico o disattivato.
//! * **Ruolo Server:** l'avviso compare nell'app e nella console; l'installazione automatica si
//!   imposta nella console del server (non da qui).
//!
//! Il controllo per l'avviso lo fa l'interfaccia (nessun privilegio); download, verifica e
//! installazione li fa il servizio privilegiato, tranne per l'AppImage che appartiene all'utente.

use anyhow::{bail, Result};
use kripta_core::policy::ClientUpdates;
use kripta_escrow::update::{self as up, Method};
use std::path::PathBuf;

/// Cartella dei download del servizio privilegiato (accanto alla configurazione di sistema).
pub fn dir() -> PathBuf {
    crate::config::system_path().parent().map(|p| p.join("updates")).unwrap_or_else(|| PathBuf::from("updates"))
}

/// Modalità in vigore e se è decisa dall'azienda.
pub fn mode() -> (ClientUpdates, bool) {
    let enterprise = crate::role::load().is_some_and(|r| r.is_enterprise());
    (crate::config::effective_policy().policy.client_updates, enterprise)
}

fn is_server() -> bool {
    crate::role::load().is_some_and(|r| r.role == crate::role::Role::Server)
}

/// Servizio privilegiato: scarica, verifica e avvia l'installazione dell'ultima versione.
pub fn install_privileged(emit: &dyn Fn(f64)) -> Result<serde_json::Value> {
    let (m, enterprise) = mode();
    if enterprise && m == ClientUpdates::Off {
        bail!(m!("err.upd_managed"));
    }
    let method = match up::detect() {
        Some(Method::AppImage(_)) | None => bail!(m!("err.upd_unsupported")),
        Some(me) => me,
    };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let v = rt.block_on(up::install(&method, &dir(), &|got, total| {
        if total > 0 {
            emit(got as f64 * 100.0 / total as f64);
        }
    }))?;
    Ok(serde_json::json!({ "version": v }))
}

/// Servizio privilegiato: installazione automatica, se scelta (criteri personali o aziendali).
/// Primo controllo cinque minuti dopo l'avvio, poi al massimo una volta al giorno.
pub fn auto_loop() {
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(300));
        let mut last = 0i64;
        loop {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
            if !is_server() && mode().0 == ClientUpdates::Auto && now - last >= up::CHECK_EVERY_SECS {
                last = now;
                if let Some(method) = up::detect().filter(|m| m.needs_admin()) {
                    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build();
                    if let Ok(rt) = rt {
                        let c = rt.block_on(up::check("it"));
                        if c.available && c.supported {
                            match rt.block_on(up::install(&method, &dir(), &|_, _| {})) {
                                Ok(v) => eprintln!("aggiornamento automatico: installazione di Kripta {v} avviata"),
                                Err(e) => eprintln!("aggiornamento automatico non riuscito: {}", up::plain(&format!("{e:#}"))),
                            }
                        } else if !c.error.is_empty() {
                            eprintln!("controllo degli aggiornamenti: {}", up::plain(&c.error));
                        }
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    });
}

/// Versione dell'eseguibile sul disco (cambia quando l'installer lo sostituisce).
pub fn version_on_disk() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let out = crate::util::command(&exe.to_string_lossy()).arg("--version").output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Interfaccia: dopo aver avviato l'installazione attende il nuovo eseguibile e si riavvia
/// (su Windows e macOS di solito lo fa già l'installer, che chiude e riapre Kripta).
pub fn relaunch_when_installed(target: String) {
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(up::INSTALL_TIMEOUT_SECS as u64);
        while std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_secs(5));
            if version_on_disk().is_some_and(|v| !kripta_core::update::newer(&target, &v)) {
                // Qualche secondo perché l'installer finisca di scrivere i file.
                std::thread::sleep(std::time::Duration::from_secs(5));
                relaunch();
            }
        }
    });
}

/// Avvia la nuova copia (che attende la chiusura di questa) ed esce.
pub fn relaunch() -> ! {
    if let Ok(exe) = std::env::current_exe() {
        let _ = crate::util::command(&exe.to_string_lossy()).args(["--after-update", &std::process::id().to_string()]).spawn();
    }
    std::process::exit(0);
}

/// All'avvio con `--after-update <pid>`: attende che la copia precedente sia uscita (massimo 30 s),
/// altrimenti il controllo dell'istanza unica la riattiverebbe invece di avviare questa.
pub fn wait_previous(args: &[String]) {
    let Some(pid) = args.iter().position(|a| a == "--after-update").and_then(|i| args.get(i + 1)).and_then(|p| p.parse::<u32>().ok()) else {
        return;
    };
    for _ in 0..60 {
        if !process_alive(pid) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

fn process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::kill(pid as i32, 0) == 0 }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return false;
            }
            let mut code = 0u32;
            let ok = GetExitCodeProcess(h, &mut code) != 0;
            CloseHandle(h);
            ok && code == STILL_ACTIVE as u32
        }
    }
}

/// `kripta update [--check] | --install [--yes]`.
pub fn cli(args: &[String]) -> Result<()> {
    let install = args.iter().any(|a| a == "--install");
    if install {
        match up::detect() {
            Some(Method::AppImage(_)) => {
                let d = dirs_user().unwrap_or_else(|| std::env::temp_dir().join("kripta-updates"));
                return up::cli(args, &d);
            }
            _ => {
                if !crate::util::is_elevated() {
                    #[cfg(windows)]
                    bail!("eseguire da un prompt dei comandi come amministratore");
                    #[cfg(not(windows))]
                    bail!("eseguire come amministratore: sudo kripta update --install");
                }
            }
        }
    }
    up::cli(args, &dir())
}

/// Cartella dei download dell'utente (AppImage).
pub fn dirs_user() -> Option<PathBuf> {
    std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .map(|d| d.join("kripta").join("updates"))
}

//! Disinstallazione completa: dopo la rimozione non resta nulla di Kripta sul computer e una
//! nuova installazione riparte da zero (ruolo da scegliere, nuova identità della postazione).
//!
//! `kripta uninstall --purge` (chiamato dai disinstallatori di Windows, Linux e dal pulsante
//! «Disinstalla Kripta» delle Impostazioni) rimuove:
//!
//! * servizi (helper privilegiato, Kripta Server), avvio automatico per tutti gli utenti e regola
//!   del firewall del server;
//! * i criteri USB applicati da Kripta (esecuzione automatica, nuovi dispositivi di input, sola
//!   lettura delle unità non aziendali): il computer torna come prima;
//! * configurazione, ruolo, identità della postazione, segreti (keyfile, cache dello sblocco,
//!   chiave della postazione, anche gli elementi del vecchio Portachiavi di Sistema su macOS),
//!   coda dei depositi, registri;
//! * i dati del server (archivio delle chiavi, chiavi del server, backup nella cartella predefinita),
//!   solo con conferma esplicita;
//! * i dati dell'app di ogni utente (impostazioni, lingue, coda dei depositi delle versioni precedenti);
//! * su macOS anche l'app stessa e il permesso Accesso completo al disco.
//!
//! **Blocchi** (installazione interattiva): la disinstallazione si ferma se sul computer ci sono
//! keyfile di unità personali di cui non è mai stata esportata una copia, o chiavi di ripristino
//! non ancora consegnate al server: cancellarli renderebbe le unità inaccessibili. Le disinstallazioni
//! silenziose (distribuzione aziendale) cancellano tutto senza domande (`--force`).
//!
//! VeraCrypt, se installato da Kripta, resta: è un programma a sé, che si disinstalla a parte.

use anyhow::{bail, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Serialize)]
pub struct Check {
    /// Questo computer ospita Kripta Server (configurato).
    pub server_data: bool,
    pub server_organization: String,
    /// Volumi con keyfile custodito solo qui e mai esportato (uso personale).
    pub unprotected_keyfiles: Vec<String>,
    /// Chiavi di ripristino sigillate non ancora consegnate al server.
    pub pending_escrows: usize,
}

impl Check {
    pub fn blocked(&self) -> bool {
        !self.unprotected_keyfiles.is_empty() || self.pending_escrows > 0
    }
}

/// Situazione prima della disinstallazione (processo privilegiato).
pub fn check() -> Check {
    let server_cfg = kripta_escrow::default_config_path();
    let server_data = server_cfg.exists();
    let server_organization = if server_data {
        kripta_escrow::load_config(&server_cfg).map(|c| c.organization).unwrap_or_default()
    } else {
        String::new()
    };
    // Unità aziendali: il keyfile è anche nel blocco sigillato per il server. Uso personale: solo qui.
    let enterprise = crate::config::Config::load().is_ok() && !crate::role::load().is_some_and(|r| r.is_personal());
    let names = crate::secstore::list();
    let unprotected_keyfiles = if enterprise {
        vec![]
    } else {
        names
            .iter()
            .filter_map(|n| n.strip_prefix("kf-"))
            .filter(|id| !names.iter().any(|m| m.strip_prefix("kfx-") == Some(*id)))
            .filter_map(|id| uuid::Uuid::parse_str(id).ok())
            .map(|u| u.to_string())
            .collect()
    };
    let mut pending_escrows = crate::escrow_client::pending_count(&crate::company::pending_dir());
    for home in homes() {
        for d in user_data_dirs(&home) {
            pending_escrows += crate::escrow_client::pending_count(&d.join("pending-escrow"));
        }
    }
    Check { server_data, server_organization, unprotected_keyfiles, pending_escrows }
}

#[derive(Debug, Default, Clone)]
pub struct Options {
    /// Cancella anche i dati del server (conferma esplicita).
    pub delete_server_data: bool,
    /// Nessun controllo (disinstallazione silenziosa).
    pub force: bool,
    /// macOS: rimuove anche Kripta.app.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub remove_app: bool,
    /// Linux: rimuove anche il pacchetto (.deb/.rpm).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub remove_package: bool,
}

/// Disinstallazione completa (come amministratore/root). Restituisce il registro delle operazioni.
pub fn purge(o: &Options) -> Result<Vec<String>> {
    if !crate::util::is_elevated() {
        bail!("eseguire come amministratore");
    }
    let mut log = vec![];
    if !o.force {
        let c = check();
        if !c.unprotected_keyfiles.is_empty() {
            bail!(
                "disinstallazione bloccata: su questo computer ci sono keyfile di unità di cui non è mai stata salvata una copia ({}). \
                 Aprire Kripta, collegare ogni unità e scegliere «Esporta keyfile», oppure annotarne la chiave di ripristino.",
                c.unprotected_keyfiles.join(", ")
            );
        }
        if c.pending_escrows > 0 {
            bail!(
                "disinstallazione bloccata: {} chiavi di ripristino non sono ancora state consegnate al server. \
                 Collegare il computer alla rete aziendale e riprovare (Kripta le invia da solo).",
                c.pending_escrows
            );
        }
        if c.server_data && !o.delete_server_data {
            bail!(
                "questo computer ospita Kripta Server: la disinstallazione cancellerebbe l'archivio delle chiavi di ripristino \
                 e le chiavi del server. Fare prima un backup o spostare il server su un'altra macchina, poi confermare \
                 la cancellazione (--delete-server-data)."
            );
        }
    }
    let mut step = |what: &str| {
        log.push(what.to_string());
        println!("{what}");
    };

    kill_other_instances();
    step("Processi di Kripta terminati.");

    // Criteri USB applicati da Kripta: si tolgono prima di eliminare la configurazione.
    let off = kripta_core::policy::Policy { block_autorun: false, block_new_hid: false, company_usb_only: false, ..Default::default() };
    for it in crate::protect::apply(&off) {
        if it.state == "error" {
            step(&format!("Criterio {}: {}", it.id, it.detail));
        }
    }
    step("Criteri di protezione USB rimossi.");

    // Server: porta del firewall (letta prima di cancellare la configurazione) e servizio.
    let server_cfg = kripta_escrow::default_config_path();
    let delete_server = o.delete_server_data || !server_cfg.exists();
    if delete_server {
        if let Ok(c) = kripta_escrow::load_config(&server_cfg) {
            let port = c.listen.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(0);
            kripta_escrow::service::close_firewall(port);
        }
        let _ = kripta_escrow::service::uninstall();
    }
    let _ = crate::servicectl::uninstall_helper();
    remove_autostart();
    step("Servizi e avvio automatico rimossi.");

    // Segreti del vecchio Portachiavi di Sistema (fino alla 2.1.2).
    #[cfg(target_os = "macos")]
    remove_keychain_items();

    let cfg_dir = crate::config::dir();
    if !delete_server {
        // I dati del server non si toccano senza richiesta esplicita (--delete-server-data).
        wipe_dir_except(&cfg_dir, &kripta_escrow::default_dir());
        step(&format!("Configurazione cancellata (dati del server conservati in {}).", kripta_escrow::default_dir().display()));
    } else {
        let _ = kripta_escrow::migrate::wipe_dir(&cfg_dir);
        step(&format!("Configurazione, segreti e dati del server cancellati ({}).", cfg_dir.display()));
    }
    for d in system_extra_dirs() {
        if d.exists() {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    for home in homes() {
        for d in user_data_dirs(&home) {
            if d.exists() {
                let _ = kripta_escrow::migrate::wipe_dir(&d);
            }
        }
        for f in user_files(&home) {
            let _ = std::fs::remove_file(f);
        }
    }
    step("Dati dell'app di tutti gli utenti cancellati.");

    #[cfg(target_os = "macos")]
    {
        let _ = crate::util::command("tccutil").args(["reset", "All", "com.kripta.desktop"]).output();
        if let Ok(out) = crate::util::command("pkgutil").args(["--pkgs=com\\.kripta\\..*"]).output() {
            for id in String::from_utf8_lossy(&out.stdout).lines() {
                let _ = crate::util::command("pkgutil").args(["--forget", id.trim()]).output();
            }
        }
        if o.remove_app {
            if let Some(app) = app_bundle() {
                let _ = std::fs::remove_dir_all(&app);
                step(&format!("{} rimossa.", app.display()));
            }
        }
    }
    #[cfg(target_os = "linux")]
    if o.remove_package {
        remove_linux_package(&mut step);
    }
    step("Disinstallazione completata: una nuova installazione ripartirà da zero.");
    Ok(log)
}

/// Cancella il contenuto di una cartella tranne una sottocartella.
fn wipe_dir_except(dir: &Path, keep: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p == keep {
            continue;
        }
        if p.is_dir() {
            let _ = kripta_escrow::migrate::wipe_dir(&p);
        } else {
            let _ = kripta_escrow::migrate::secure_delete(&p);
        }
    }
}

/// Cartelle personali degli utenti del computer.
fn homes() -> Vec<PathBuf> {
    let mut out = vec![];
    #[cfg(target_os = "macos")]
    let (base, extra): (&str, &[&str]) = ("/Users", &["/var/root"]);
    #[cfg(target_os = "linux")]
    let (base, extra): (&str, &[&str]) = ("/home", &["/root"]);
    #[cfg(windows)]
    let base_owned = format!("{}\\Users", std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()));
    #[cfg(windows)]
    let (base, extra): (&str, &[&str]) = (base_owned.as_str(), &[]);
    if let Ok(rd) = std::fs::read_dir(base) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || ["Shared", "Public", "Default", "Default User", "All Users"].contains(&name.as_str()) {
                continue;
            }
            if e.path().is_dir() {
                out.push(e.path());
            }
        }
    }
    out.extend(extra.iter().map(PathBuf::from).filter(|p| p.is_dir()));
    out
}

/// Cartelle dell'app nel profilo di un utente (identificatore `com.kripta.desktop`).
fn user_data_dirs(home: &Path) -> Vec<PathBuf> {
    const ID: &str = "com.kripta.desktop";
    #[cfg(target_os = "macos")]
    let rel = ["Library/Application Support", "Library/Caches", "Library/WebKit", "Library/HTTPStorages", "Library/Logs"];
    #[cfg(target_os = "linux")]
    let rel = [".local/share", ".config", ".cache"];
    #[cfg(windows)]
    let rel = ["AppData\\Roaming", "AppData\\Local"];
    let mut v: Vec<PathBuf> = rel.iter().map(|r| home.join(r).join(ID)).collect();
    #[cfg(target_os = "macos")]
    v.push(home.join("Library/Saved Application State").join(format!("{ID}.savedState")));
    v.retain(|p| p.exists());
    v
}

/// File singoli dell'app nel profilo di un utente (avvio automatico, preferenze).
fn user_files(home: &Path) -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    let f = vec![home.join("Library/LaunchAgents/com.kripta.agent.plist"), home.join("Library/Preferences/com.kripta.desktop.plist")];
    #[cfg(target_os = "linux")]
    let f = vec![home.join(".config/autostart/kripta.desktop")];
    #[cfg(windows)]
    let f: Vec<PathBuf> = {
        let _ = home;
        vec![]
    };
    f
}

/// Cartelle di sistema oltre a quella della configurazione (registri).
fn system_extra_dirs() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    return vec![PathBuf::from("/Library/Logs/Kripta")];
    #[cfg(target_os = "linux")]
    return vec![PathBuf::from("/var/log/kripta"), PathBuf::from("/run/kripta")];
    #[cfg(windows)]
    return vec![];
}

fn remove_autostart() {
    #[cfg(windows)]
    {
        let _ = crate::util::command("schtasks").args(["/Delete", "/TN", "Kripta", "/F"]).output();
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        for home in homes() {
            if let Ok(m) = std::fs::metadata(&home) {
                let _ = crate::util::command("launchctl").args(["bootout", &format!("gui/{}/com.kripta.agent", m.uid())]).output();
            }
        }
    }
}

/// Termina le altre istanze di Kripta (interfaccia degli utenti, agenti), non questo processo.
fn kill_other_instances() {
    let me = std::process::id();
    #[cfg(windows)]
    {
        let _ = crate::util::command("taskkill").args(["/F", "/FI", &format!("PID ne {me}"), "/IM", "kripta.exe"]).output();
    }
    #[cfg(unix)]
    {
        if let Ok(out) = crate::util::command("pgrep").args(["-x", "kripta"]).output() {
            for pid in String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| l.trim().parse::<i32>().ok()) {
                if pid as u32 != me && pid as u32 != parent_pid() {
                    unsafe {
                        libc::kill(pid, libc::SIGTERM);
                    }
                }
            }
        }
    }
}

#[cfg(unix)]
fn parent_pid() -> u32 {
    unsafe { libc::getppid() as u32 }
}

#[cfg(target_os = "macos")]
fn remove_keychain_items() {
    const KC: &str = "/Library/Keychains/System.keychain";
    let Ok(out) = crate::util::command("security").args(["dump-keychain", KC]).output() else { return };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut services: Vec<String> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("\"svce\"<blob>=\"").and_then(|r| r.strip_suffix('"')))
        .filter(|s| s.starts_with("com.kripta."))
        .map(str::to_string)
        .collect();
    services.sort();
    services.dedup();
    for s in services {
        let _ = crate::util::command("security").args(["delete-generic-password", "-s", &s, KC]).output();
    }
}

/// macOS: cartella Kripta.app che contiene questo eseguibile.
#[cfg(target_os = "macos")]
fn app_bundle() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    exe.ancestors().find(|p| p.extension().is_some_and(|x| x == "app")).map(Path::to_path_buf)
}

#[cfg(target_os = "linux")]
fn remove_linux_package(step: &mut dyn FnMut(&str)) {
    let ok = |cmd: &str, args: &[&str]| crate::util::command(cmd).args(args).output().map(|o| o.status.success()).unwrap_or(false);
    if std::env::var_os("APPIMAGE").is_some() {
        step("AppImage: cancellare il file .AppImage a mano.");
    } else if ok("dpkg", &["-s", "kripta"]) {
        // Lo script di rimozione richiama `kripta uninstall --purge`, che a questo punto non trova più nulla.
        let r = ok("apt-get", &["remove", "-y", "kripta"]) || ok("dpkg", &["-r", "kripta"]);
        step(if r { "Pacchetto kripta rimosso." } else { "Rimozione del pacchetto non riuscita: sudo apt remove kripta" });
    } else if ok("rpm", &["-q", "kripta"]) {
        let r = ok("rpm", &["-e", "kripta"]);
        step(if r { "Pacchetto kripta rimosso." } else { "Rimozione del pacchetto non riuscita: sudo rpm -e kripta" });
    }
}

/// Avvia la disinstallazione completa in un processo separato che sopravvive alla rimozione del
/// servizio privilegiato (dal quale viene lanciato) e all'uscita dell'interfaccia.
pub fn spawn_detached(delete_server_data: bool) -> Result<()> {
    if !crate::util::is_elevated() {
        bail!("eseguire come amministratore");
    }
    let exe = std::env::current_exe()?;
    #[cfg(windows)]
    {
        // Il disinstallatore di Windows rimuove anche i file del programma e la voce in «App installate».
        let dir = exe.parent().map(Path::to_path_buf).unwrap_or_default();
        let un = dir.join("uninstall.exe");
        use std::os::windows::process::CommandExt;
        const DETACHED: u32 = 0x0000_0008 | 0x0000_0200 | 0x0800_0000;
        if un.exists() {
            std::process::Command::new(&un).arg("/S").creation_flags(DETACHED).spawn()?;
        } else {
            let mut c = std::process::Command::new(&exe);
            c.args(["uninstall", "--purge", "--yes", "--force"]);
            if delete_server_data {
                c.arg("--delete-server-data");
            }
            c.creation_flags(DETACHED).spawn()?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let mut c = std::process::Command::new(&exe);
        c.args(["uninstall", "--purge", "--yes", "--force"]);
        if delete_server_data {
            c.arg("--delete-server-data");
        }
        #[cfg(target_os = "macos")]
        c.arg("--remove-app");
        #[cfg(target_os = "linux")]
        c.arg("--remove-package");
        c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        // Nuova sessione: la rimozione del servizio (e la chiusura dell'interfaccia) non lo interrompe.
        unsafe {
            c.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        c.spawn()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keyfile di unità personali: bloccano la disinstallazione finché non ne viene esportata una copia.
    /// Solo controlli in lettura: la disinstallazione vera non si prova sul computer di sviluppo.
    #[cfg(debug_assertions)]
    #[test]
    fn keyfiles_block_until_exported() {
        let _l = crate::config::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("kripta-un-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&root).unwrap();
        std::env::set_var("KRIPTA_CONFIG", root.join("kripta.toml"));
        assert!(check().unprotected_keyfiles.is_empty());
        let vid = uuid::Uuid::new_v4();
        crate::secstore::put(&format!("kf-{}", vid.simple()), b"keyfile").unwrap();
        crate::secstore::put("unlock-cache", b"{}").unwrap();
        let c = check();
        assert_eq!(c.unprotected_keyfiles, vec![vid.to_string()]);
        assert!(c.blocked());
        crate::secstore::put(&crate::engine::exported_marker(&vid), b"1").unwrap();
        assert!(check().unprotected_keyfiles.is_empty());
        std::env::remove_var("KRIPTA_CONFIG");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wipe_keeps_server_folder() {
        let root = std::env::temp_dir().join(format!("kripta-wipe-{}", uuid::Uuid::new_v4().simple()));
        let server = root.join("Server");
        std::fs::create_dir_all(server.join("backups")).unwrap();
        std::fs::create_dir_all(root.join("secrets")).unwrap();
        std::fs::write(root.join("kripta.toml"), "x").unwrap();
        std::fs::write(root.join("secrets/kf-1.secret"), "k").unwrap();
        std::fs::write(server.join("private.key"), "p").unwrap();
        wipe_dir_except(&root, &server);
        assert!(!root.join("kripta.toml").exists());
        assert!(!root.join("secrets").exists());
        assert!(server.join("private.key").exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}

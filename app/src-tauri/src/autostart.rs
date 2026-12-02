//! Avvio automatico all'accesso, in background (`--background`), con l'icona nella barra
//! dei menu (macOS) o nell'area di notifica (Windows, Linux).
//!
//! Kripta si registra da solo a ogni avvio (finché l'opzione è attiva nelle Impostazioni),
//! così l'avvio automatico funziona anche dopo un aggiornamento o uno spostamento dell'app:
//!
//! * **macOS:** LaunchAgent dell'utente `~/Library/LaunchAgents/com.kripta.agent.plist`
//!   (`RunAtLoad`; `KeepAlive` riavvia Kripta se termina in modo anomalo, non se l'utente
//!   sceglie «Esci da Kripta»).
//! * **Windows:** attività pianificata «Kripta» all'accesso dell'utente con privilegi
//!   massimi: l'app richiede l'amministratore e la chiave `Run` del registro non avvia
//!   programmi elevati. L'installer crea la stessa attività e la rimuove alla disinstallazione.
//! * **Linux:** `~/.config/autostart/kripta.desktop` (standard XDG). I pacchetti .deb/.rpm
//!   installano anche `/etc/xdg/autostart/kripta.desktop`; disattivare l'opzione scrive
//!   la voce utente con `Hidden=true`, che per lo standard XDG prevale su quella di sistema.

#[allow(unused_imports)]
use anyhow::{bail, Context, Result};
use std::path::PathBuf;

#[allow(dead_code)]
fn exe() -> Result<PathBuf> {
    // AppImage: l'eseguibile reale è in un mount temporaneo, va avviato il file .AppImage.
    if let Some(p) = std::env::var_os("APPIMAGE") {
        return Ok(PathBuf::from(p));
    }
    let p = std::env::current_exe().context("percorso dell'eseguibile")?;
    // Su Windows canonicalize produrrebbe un percorso \\?\..., non accettato da schtasks.
    if cfg!(windows) {
        return Ok(p);
    }
    Ok(std::fs::canonicalize(&p).unwrap_or(p))
}

#[allow(dead_code)]
fn home() -> Result<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).context("HOME non impostata")
}

/// Attiva o disattiva l'avvio automatico all'accesso.
pub fn apply(enabled: bool) -> Result<()> {
    if cfg!(debug_assertions) && std::env::var_os("KRIPTA_DEV_AUTOSTART").is_none() {
        // Le build di sviluppo non si registrano (eviterebbe di avviare target/debug all'accesso).
        return Ok(());
    }
    imp::apply(enabled)
}

/// L'avvio automatico è attualmente registrato?
pub fn is_registered() -> bool {
    imp::is_registered()
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    const LABEL: &str = "com.kripta.agent";

    fn plist_path() -> Result<PathBuf> {
        Ok(home()?.join("Library/LaunchAgents").join(format!("{LABEL}.plist")))
    }

    fn xml_escape(s: &str) -> String {
        s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
    }

    pub fn apply(enabled: bool) -> Result<()> {
        let path = plist_path()?;
        if !enabled {
            if path.exists() {
                std::fs::remove_file(&path)?;
            }
            return Ok(());
        }
        let exe = exe()?;
        let body = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Creato da Kripta: avvio all'accesso nella barra dei menu. Si disattiva da Kripta › Impostazioni. -->
<plist version="1.0"><dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key><array><string>{}</string><string>--background</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProcessType</key><string>Interactive</string>
</dict></plist>
"#,
            xml_escape(&exe.to_string_lossy())
        );
        if std::fs::read_to_string(&path).ok().as_deref() == Some(body.as_str()) {
            return Ok(());
        }
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(&path, body)?;
        // Il file viene letto da launchd al prossimo accesso; non lo carichiamo ora
        // (avvierebbe una seconda istanza mentre questa è già in esecuzione).
        Ok(())
    }

    pub fn is_registered() -> bool {
        plist_path().map(|p| p.exists()).unwrap_or(false)
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod imp {
    use super::*;
    const SYSTEM_ENTRY: &str = "/etc/xdg/autostart/kripta.desktop";

    fn user_entry() -> Result<PathBuf> {
        let base = match std::env::var_os("XDG_CONFIG_HOME") {
            Some(p) if !p.is_empty() => PathBuf::from(p),
            _ => home()?.join(".config"),
        };
        Ok(base.join("autostart/kripta.desktop"))
    }

    fn quote(s: &str) -> String {
        // Quoting della chiave Exec (Desktop Entry Specification).
        let mut q = String::from("\"");
        for c in s.chars() {
            if matches!(c, '"' | '`' | '$' | '\\') {
                q.push('\\');
            }
            q.push(c);
        }
        q.push('"');
        q.replace('%', "%%")
    }

    pub fn apply(enabled: bool) -> Result<()> {
        let path = user_entry()?;
        let system = std::path::Path::new(SYSTEM_ENTRY).exists();
        let body = if enabled {
            if system && std::env::var_os("APPIMAGE").is_none() {
                // La voce di sistema del pacchetto basta: togli un'eventuale disattivazione.
                if path.exists() {
                    std::fs::remove_file(&path)?;
                }
                return Ok(());
            }
            format!(
                "[Desktop Entry]\nType=Application\nName=Kripta\nComment=Kripta\nExec={} --background\nIcon=kripta\nTerminal=false\nX-GNOME-Autostart-enabled=true\nX-GNOME-Autostart-Delay=3\n",
                quote(&exe()?.to_string_lossy())
            )
        } else {
            // Hidden=true disattiva anche la voce di sistema con lo stesso nome.
            "[Desktop Entry]\nType=Application\nName=Kripta\nExec=kripta --background\nHidden=true\nX-GNOME-Autostart-enabled=false\n".to_string()
        };
        if std::fs::read_to_string(&path).ok().as_deref() == Some(body.as_str()) {
            return Ok(());
        }
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(&path, body)?;
        Ok(())
    }

    pub fn is_registered() -> bool {
        match user_entry().ok().and_then(|p| std::fs::read_to_string(p).ok()) {
            Some(s) => !s.lines().any(|l| l.trim() == "Hidden=true"),
            None => std::path::Path::new(SYSTEM_ENTRY).exists(),
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    const TASK: &str = "Kripta";

    fn user() -> String {
        let name = std::env::var("USERNAME").unwrap_or_default();
        match std::env::var("USERDOMAIN") {
            Ok(d) if !d.is_empty() => format!("{d}\\{name}"),
            _ => name,
        }
    }

    pub fn apply(enabled: bool) -> Result<()> {
        if !enabled {
            if is_registered() {
                let out = crate::util::command("schtasks").args(["/Delete", "/TN", TASK, "/F"]).output()?;
                if !out.status.success() {
                    bail!("schtasks /Delete: {}", String::from_utf8_lossy(&out.stderr).trim());
                }
            }
            return Ok(());
        }
        let tr = format!("\"{}\" --background", exe()?.display());
        let out = crate::util::command("schtasks")
            .args(["/Create", "/F", "/TN", TASK, "/TR", &tr, "/SC", "ONLOGON", "/RL", "HIGHEST", "/IT", "/RU", &user()])
            .output()?;
        if !out.status.success() {
            bail!("schtasks /Create: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(())
    }

    pub fn is_registered() -> bool {
        crate::util::command("schtasks").args(["/Query", "/TN", TASK]).output().map(|o| o.status.success()).unwrap_or(false)
    }
}

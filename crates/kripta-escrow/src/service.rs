//! Servizio di sistema del server (avvio automatico) e regole del firewall.
//!
//! * Linux: unità systemd `kripta-server.service`
//! * macOS: LaunchDaemon `com.kripta.server`
//! * Windows: servizio `KriptaServer` (avvio automatico, account LocalSystem)

#[cfg(not(windows))]
use anyhow::{bail, Context};
use anyhow::Result;
use std::path::Path;
#[cfg(not(windows))]
use std::process::Command;

#[cfg(target_os = "linux")]
const UNIT: &str = "/etc/systemd/system/kripta-server.service";
#[cfg(target_os = "macos")]
const PLIST: &str = "/Library/LaunchDaemons/com.kripta.server.plist";

#[cfg(not(windows))]
fn run(cmd: &str, args: &[&str]) -> Result<()> {
    let out = Command::new(cmd).args(args).output().with_context(|| format!("esecuzione di {cmd}"))?;
    if !out.status.success() {
        bail!("{cmd} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Installa (o reinstalla) e avvia il servizio.
pub fn install(exe: &Path, prefix: &[&str], config: &Path, port: u16) -> Result<()> {
    let mut args: Vec<String> = prefix.iter().map(|s| s.to_string()).collect();
    args.extend(["--config".into(), config.display().to_string()]);
    #[cfg(target_os = "linux")]
    {
        let q = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
        let mut exec = vec![q(&exe.display().to_string())];
        exec.extend(args.iter().map(|a| q(a)));
        exec.push("serve".into());
        let rw = config.parent().map(|p| p.display().to_string()).unwrap_or_else(|| "/etc/kripta".into());
        let unit = format!(
            "[Unit]\nDescription=Kripta Server (archivio chiavi di ripristino)\nAfter=network-online.target\nWants=network-online.target\n\n\
             [Service]\nExecStart={}\nRestart=on-failure\nRestartSec=5\nNoNewPrivileges=true\nPrivateTmp=true\n\
             ProtectSystem=full\nReadWritePaths={} /etc/kripta\n\n[Install]\nWantedBy=multi-user.target\n",
            exec.join(" "),
            q(&rw)
        );
        std::fs::write(UNIT, unit)?;
        run("systemctl", &["daemon-reload"])?;
        run("systemctl", &["enable", "kripta-server.service"])?;
        run("systemctl", &["restart", "kripta-server.service"])?;
    }
    #[cfg(target_os = "macos")]
    {
        let mut prog = format!("    <string>{}</string>\n", xml_escape(&exe.display().to_string()));
        for a in &args {
            prog.push_str(&format!("    <string>{}</string>\n", xml_escape(a)));
        }
        prog.push_str("    <string>serve</string>\n");
        std::fs::create_dir_all("/Library/Logs/Kripta").ok();
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\"><dict>\n  <key>Label</key><string>com.kripta.server</string>\n  <key>ProgramArguments</key>\n  <array>\n{prog}  </array>\n\
             \x20 <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><true/>\n\
             \x20 <key>StandardErrorPath</key><string>/Library/Logs/Kripta/server.log</string>\n</dict></plist>\n"
        );
        let _ = run("launchctl", &["bootout", "system/com.kripta.server"]);
        std::fs::write(PLIST, plist)?;
        run("launchctl", &["bootstrap", "system", PLIST])?;
    }
    #[cfg(windows)]
    {
        windows::install(exe, &args)?;
    }
    open_firewall(port);
    Ok(())
}

pub fn uninstall() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = run("systemctl", &["disable", "--now", "kripta-server.service"]);
        let _ = std::fs::remove_file(UNIT);
        let _ = run("systemctl", &["daemon-reload"]);
    }
    #[cfg(target_os = "macos")]
    {
        let _ = run("launchctl", &["bootout", "system/com.kripta.server"]);
        let _ = std::fs::remove_file(PLIST);
    }
    #[cfg(windows)]
    {
        windows::uninstall()?;
    }
    Ok(())
}

/// Rimozione dall'interno del servizio stesso (server migrato): il processo non deve attendere
/// l'arresto del proprio servizio, che aspetterebbe a sua volta la fine del processo.
pub fn remove_self() {
    #[cfg(target_os = "linux")]
    {
        // Senza --now: il processo termina da solo con esito 0 e systemd non lo riavvia.
        let _ = run("systemctl", &["disable", "kripta-server.service"]);
        let _ = std::fs::remove_file(UNIT);
        let _ = run("systemctl", &["daemon-reload"]);
    }
    #[cfg(target_os = "macos")]
    {
        // KeepAlive riavvierebbe il processo: si rimuove il job, che termina anche questo processo.
        if std::fs::remove_file(PLIST).is_ok() {
            let _ = Command::new("launchctl").args(["bootout", "system/com.kripta.server"]).spawn();
            std::thread::sleep(std::time::Duration::from_secs(30));
        }
    }
    #[cfg(windows)]
    {
        let _ = windows::uninstall();
    }
}

/// Il servizio è installato?
pub fn is_installed() -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new(UNIT).exists()
    }
    #[cfg(target_os = "macos")]
    {
        Path::new(PLIST).exists()
    }
    #[cfg(windows)]
    {
        windows::is_installed()
    }
}

fn rule_name(port: u16) -> String {
    format!("Kripta Server TCP {port}")
}

/// Apre la porta in ingresso nel firewall di sistema (best effort: un errore non blocca il server).
pub fn open_firewall(port: u16) {
    if port == 0 {
        return;
    }
    #[cfg(windows)]
    {
        let name = rule_name(port);
        let _ = windows::netsh(&["advfirewall", "firewall", "delete", "rule", &format!("name={name}")]);
        let _ = windows::netsh(&[
            "advfirewall", "firewall", "add", "rule", &format!("name={name}"), "dir=in", "action=allow", "protocol=TCP",
            &format!("localport={port}"),
        ]);
    }
    #[cfg(target_os = "linux")]
    {
        let p = format!("{port}/tcp");
        if run("firewall-cmd", &["--state"]).is_ok() {
            let _ = run("firewall-cmd", &["--permanent", &format!("--add-port={p}")]);
            let _ = run("firewall-cmd", &["--reload"]);
        } else if run("ufw", &["status"]).is_ok() {
            let _ = run("ufw", &["allow", &p, "comment", &rule_name(port)]);
        }
    }
    #[cfg(target_os = "macos")]
    {
        // Il firewall applicativo di macOS consente le app firmate; nessuna regola per porta.
        let _ = rule_name(port);
    }
}

pub fn close_firewall(port: u16) {
    if port == 0 {
        return;
    }
    #[cfg(windows)]
    {
        let _ = windows::netsh(&["advfirewall", "firewall", "delete", "rule", &format!("name={}", rule_name(port))]);
    }
    #[cfg(target_os = "linux")]
    {
        let p = format!("{port}/tcp");
        if run("firewall-cmd", &["--state"]).is_ok() {
            let _ = run("firewall-cmd", &["--permanent", &format!("--remove-port={p}")]);
            let _ = run("firewall-cmd", &["--reload"]);
        } else if run("ufw", &["status"]).is_ok() {
            let _ = run("ufw", &["delete", "allow", &p]);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = rule_name(port);
    }
}

#[cfg(windows)]
pub mod windows {
    use anyhow::Result;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;
    use windows_service::service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo, ServiceStartType,
        ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    pub const NAME: &str = "KriptaServer";
    static CONFIG: OnceLock<PathBuf> = OnceLock::new();

    pub fn netsh(args: &[&str]) -> Result<()> {
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new("netsh").args(args).creation_flags(0x0800_0000).output()?;
        if !out.status.success() {
            anyhow::bail!("netsh: {}", String::from_utf8_lossy(&out.stdout).trim());
        }
        Ok(())
    }

    define_windows_service!(ffi_service_main, service_main);

    /// Chiamato da Gestione servizi (`… service run`).
    pub fn run(config: PathBuf) -> Result<()> {
        let _ = CONFIG.set(config);
        service_dispatcher::start(NAME, ffi_service_main)?;
        Ok(())
    }

    fn service_main(_args: Vec<OsString>) {
        if let Err(e) = run_service() {
            let log = crate::default_dir().join("server-error.log");
            let _ = std::fs::write(log, format!("{e:#}"));
        }
    }

    fn status(state: ServiceState, accept: ServiceControlAccept, code: u32) -> ServiceStatus {
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        }
    }

    fn run_service() -> Result<()> {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let tx = Mutex::new(Some(tx));
        let handle = service_control_handler::register(NAME, move |ev| match ev {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if let Some(t) = tx.lock().unwrap().take() {
                    let _ = t.send(());
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        handle.set_service_status(status(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN, 0))?;
        let result = (|| {
            let cfg = crate::load_config(CONFIG.get().expect("config"))?;
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            let r = rt.block_on(crate::web::serve(cfg, async {
                let _ = rx.await;
            }));
            drop(rt);
            r
        })();
        // Server migrato: cartella cancellata e servizio contrassegnato per la rimozione (Gestione
        // servizi lo elimina appena risulta arrestato, qui sotto).
        crate::migrate::post_exit_cleanup();
        let code = if result.is_ok() { 0 } else { 1 };
        handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty(), code))?;
        result
    }

    pub fn install(exe: &Path, args: &[String]) -> Result<()> {
        let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
        uninstall_with(&mgr);
        let mut launch_arguments: Vec<OsString> = args.iter().map(OsString::from).collect();
        launch_arguments.extend([OsString::from("service"), OsString::from("run")]);
        let info = ServiceInfo {
            name: NAME.into(),
            display_name: "Kripta Server".into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe.to_path_buf(),
            launch_arguments,
            dependencies: vec![],
            account_name: None,
            account_password: None,
        };
        let svc = mgr.create_service(&info, ServiceAccess::START | ServiceAccess::CHANGE_CONFIG)?;
        let _ = svc.set_description("Kripta: archivio delle chiavi di ripristino e registrazione delle postazioni");
        svc.start::<&str>(&[])?;
        Ok(())
    }

    fn uninstall_with(mgr: &ServiceManager) {
        if let Ok(s) = mgr.open_service(NAME, ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS) {
            let _ = s.stop();
            for _ in 0..20 {
                match s.query_status() {
                    Ok(st) if st.current_state != ServiceState::Stopped => std::thread::sleep(Duration::from_millis(250)),
                    _ => break,
                }
            }
            let _ = s.delete();
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    pub fn uninstall() -> Result<()> {
        let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        uninstall_with(&mgr);
        Ok(())
    }

    pub fn is_installed() -> bool {
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .and_then(|m| m.open_service(NAME, ServiceAccess::QUERY_STATUS))
            .is_ok()
    }
}

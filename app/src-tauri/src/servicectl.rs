//! Servizio privilegiato del client (`kripta --service`), installato dagli installer:
//! consente all'utente senza diritti di amministratore di cifrare e sbloccare le unità.
//!
//! * Linux: unità systemd `kripta-helper.service` (socket `/run/kripta/helper.sock`)
//! * macOS: LaunchDaemon `com.kripta.helper` (socket `/var/run/kripta-helper.sock`)
//! * Windows: servizio `KriptaHelper` (named pipe `\\.\pipe\kripta-helper`)

use anyhow::{bail, Result};
#[cfg(unix)]
use anyhow::Context;

#[cfg(target_os = "linux")]
const UNIT: &str = "/etc/systemd/system/kripta-helper.service";
#[cfg(target_os = "macos")]
const PLIST: &str = "/Library/LaunchDaemons/com.kripta.helper.plist";

#[cfg(unix)]
fn run(cmd: &str, args: &[&str]) -> Result<()> {
    let out = std::process::Command::new(cmd).args(args).output().with_context(|| format!("esecuzione di {cmd}"))?;
    if !out.status.success() {
        bail!("{cmd} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

pub fn install_helper() -> Result<()> {
    if !crate::util::is_elevated() {
        bail!("eseguire come amministratore (sudo)");
    }
    let exe = std::env::current_exe()?;
    #[cfg(target_os = "linux")]
    {
        let unit = format!(
            "# Servizio privilegiato di Kripta: operazioni sui dischi senza password amministratore\n\
             [Unit]\nDescription=Kripta helper privilegiato\nAfter=local-fs.target\n\n\
             [Service]\nExecStart=\"{}\" --service\nRuntimeDirectory=kripta\nRestart=on-failure\n\n\
             [Install]\nWantedBy=multi-user.target\n",
            exe.display()
        );
        std::fs::write(UNIT, unit)?;
        run("systemctl", &["daemon-reload"])?;
        run("systemctl", &["enable", "kripta-helper.service"])?;
        run("systemctl", &["restart", "kripta-helper.service"])?;
    }
    #[cfg(target_os = "macos")]
    {
        let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\"><dict>\n  <key>Label</key><string>com.kripta.helper</string>\n  <key>ProgramArguments</key><array>\n\
             \x20   <string>{}</string><string>--service</string>\n  </array>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><true/>\n</dict></plist>\n",
            esc(&exe.display().to_string())
        );
        let _ = run("launchctl", &["bootout", "system/com.kripta.helper"]);
        std::fs::write(PLIST, plist)?;
        run("launchctl", &["bootstrap", "system", PLIST])?;
    }
    #[cfg(windows)]
    {
        win::install(&exe)?;
    }
    Ok(())
}

pub fn uninstall_helper() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = run("systemctl", &["disable", "--now", "kripta-helper.service"]);
        let _ = std::fs::remove_file(UNIT);
        let _ = run("systemctl", &["daemon-reload"]);
    }
    #[cfg(target_os = "macos")]
    {
        let _ = run("launchctl", &["bootout", "system/com.kripta.helper"]);
        let _ = std::fs::remove_file(PLIST);
    }
    #[cfg(windows)]
    {
        win::uninstall()?;
    }
    Ok(())
}

#[cfg(windows)]
pub mod win {
    use anyhow::Result;
    use std::ffi::OsString;
    use std::path::Path;
    use std::time::Duration;
    use windows_service::service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo, ServiceStartType,
        ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    pub const NAME: &str = "KriptaHelper";

    define_windows_service!(ffi_service_main, service_main);

    /// `kripta.exe --service`, avviato da Gestione servizi.
    pub fn run() -> Result<()> {
        service_dispatcher::start(NAME, ffi_service_main)?;
        Ok(())
    }

    fn status(state: ServiceState, accept: ServiceControlAccept) -> ServiceStatus {
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(5),
            process_id: None,
        }
    }

    fn service_main(_args: Vec<OsString>) {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let Ok(handle) = service_control_handler::register(NAME, move |ev| match ev {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }) else {
            return;
        };
        let _ = handle.set_service_status(status(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN));
        std::thread::spawn(|| {
            if let Err(e) = crate::helper::win::serve_forever() {
                eprintln!("KriptaHelper: {e:#}");
            }
        });
        let _ = rx.recv();
        let _ = handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()));
    }

    pub fn install(exe: &Path) -> Result<()> {
        let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
        remove(&mgr);
        let info = ServiceInfo {
            name: NAME.into(),
            display_name: "Kripta Helper".into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe.to_path_buf(),
            launch_arguments: vec![OsString::from("--service")],
            dependencies: vec![],
            account_name: None,
            account_password: None,
        };
        let svc = mgr.create_service(&info, ServiceAccess::START | ServiceAccess::CHANGE_CONFIG)?;
        let _ = svc.set_description("Kripta: cifratura e sblocco delle unità per gli utenti senza diritti di amministratore");
        svc.start::<&str>(&[])?;
        Ok(())
    }

    fn remove(mgr: &ServiceManager) {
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
        remove(&mgr);
        Ok(())
    }
}

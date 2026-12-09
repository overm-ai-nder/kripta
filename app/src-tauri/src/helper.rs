//! Esecuzione delle operazioni privilegiate.
//!
//! Strategie, in ordine di preferenza:
//! 1. Il processo è già root/amministratore (sempre vero su Windows, dove
//!    l'app richiede l'elevazione tramite manifest): esecuzione in-process.
//! 2. (Linux/macOS) Servizio di sistema Kripta installato dall'IT, in ascolto
//!    su un socket locale: nessuna richiesta di password amministratore.
//! 3. (Linux/macOS) Elevazione su richiesta (pkexec / finestra di
//!    autorizzazione di macOS): l'helper elevato si ricollega all'interfaccia
//!    tramite un socket in una cartella privata (0700) con token monouso.
//!
//! Su Windows l'app non richiede più l'elevazione: le operazioni privilegiate passano dal servizio
//! `KriptaHelper` (LocalSystem, installato dall'installer) tramite la named pipe `\\.\pipe\kripta-helper`,
//! accessibile agli utenti autenticati locali e rifiutata alle connessioni di rete.

use crate::engine;
use crate::protocol::{Event, Request};
use anyhow::{bail, Result};

/// Esegue `req` con privilegi elevati; `on_progress` riceve gli eventi di avanzamento.
pub fn run_privileged(req: &Request, on_progress: &dyn Fn(&str, f64, &str)) -> Result<serde_json::Value> {
    if crate::util::is_elevated() {
        let result = std::cell::RefCell::new(None);
        engine::handle(req, &|ev| match ev {
            Event::Progress { phase, pct, detail } => on_progress(&phase, pct, &detail),
            other => *result.borrow_mut() = Some(other),
        });
        return finish(result.into_inner());
    }
    #[cfg(unix)]
    {
        unix::run(req, on_progress)
    }
    #[cfg(windows)]
    {
        win::run(req, on_progress)
    }
}

/// Invia la richiesta e legge gli eventi fino a `done`/`error`.
fn exchange_rw(mut w: impl std::io::Write, r: impl std::io::Read, req: &Request, on_progress: &dyn Fn(&str, f64, &str)) -> Result<serde_json::Value> {
    use std::io::BufRead;
    let mut line = serde_json::to_string(req)?;
    line.push('\n');
    w.write_all(line.as_bytes())?;
    w.flush()?;
    zeroize::Zeroize::zeroize(&mut line);
    let mut last = None;
    for l in std::io::BufReader::new(r).lines() {
        let ev: Event = serde_json::from_str(&l?)?;
        match ev {
            Event::Progress { phase, pct, detail } => on_progress(&phase, pct, &detail),
            other => {
                last = Some(other);
                break;
            }
        }
    }
    finish(last)
}

/// Legge una richiesta, la esegue ed emette gli eventi. `peer`: identità (uid, gid) verificata dal kernel.
fn serve_rw(r: impl std::io::Read, w: impl std::io::Write, peer: Option<(u32, u32)>) -> Result<()> {
    use std::io::BufRead;
    let mut br = std::io::BufReader::new(r);
    let mut line = String::new();
    br.read_line(&mut line)?;
    let mut req: Request = serde_json::from_str(&line)?;
    zeroize::Zeroize::zeroize(&mut line);
    // In modalità servizio l'identità dell'utente viene dal kernel, non dalla richiesta.
    if let Some((puid, pgid)) = peer {
        if let Request::Unlock { uid, gid, .. } | Request::AutoUnlock { uid, gid, .. } | Request::FidoUnlock { uid, gid, .. } = &mut req {
            *uid = puid;
            *gid = pgid;
        }
    }
    let w2 = std::sync::Mutex::new(w);
    engine::handle(&req, &|ev| {
        if let Ok(mut s) = serde_json::to_string(&ev) {
            s.push('\n');
            let mut g = w2.lock().unwrap();
            let _ = g.write_all(s.as_bytes());
            let _ = g.flush();
        }
    });
    Ok(())
}

fn finish(ev: Option<Event>) -> Result<serde_json::Value> {
    match ev {
        Some(Event::Done { result }) => Ok(result),
        Some(Event::Error { message }) => bail!(message),
        _ => bail!(m!("err.helper_died")),
    }
}

#[cfg(unix)]
pub mod unix {
    use super::*;
    use anyhow::Context;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    #[cfg(target_os = "linux")]
    pub const SERVICE_SOCKET: &str = "/run/kripta/helper.sock";
    #[cfg(target_os = "macos")]
    pub const SERVICE_SOCKET: &str = "/var/run/kripta-helper.sock";

    fn exchange(stream: UnixStream, req: &Request, on_progress: &dyn Fn(&str, f64, &str)) -> Result<serde_json::Value> {
        let w = stream.try_clone()?;
        exchange_rw(w, stream, req, on_progress)
    }

    pub fn run(req: &Request, on_progress: &dyn Fn(&str, f64, &str)) -> Result<serde_json::Value> {
        if Path::new(SERVICE_SOCKET).exists() {
            if let Ok(s) = UnixStream::connect(SERVICE_SOCKET) {
                return exchange(s, req, on_progress);
            }
        }
        // Elevazione su richiesta.
        let dir = std::env::temp_dir().join(format!("kripta-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        let sock = dir.join("h.sock");
        let res = (|| {
            let listener = UnixListener::bind(&sock)?;
            listener.set_nonblocking(true)?;
            let token = uuid::Uuid::new_v4().simple().to_string();
            let mut child = spawn_elevated(&sock, &token)?;
            let started = Instant::now();
            let stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if let Some(status) = child.try_wait()? {
                            let _ = status;
                            bail!(m!("err.auth_cancelled"));
                        }
                        if started.elapsed() > Duration::from_secs(300) {
                            let _ = child.kill();
                            bail!(m!("err.auth_timeout"));
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            stream.set_nonblocking(false)?;
            let mut r = BufReader::new(stream.try_clone()?);
            let mut first = String::new();
            r.read_line(&mut first)?;
            if first.trim() != token {
                bail!(m!("err.helper_auth"));
            }
            let out = exchange(stream, req, on_progress);
            let _ = child.wait();
            out
        })();
        let _ = std::fs::remove_dir_all(&dir);
        res
    }

    fn shell_quote(s: &str) -> String {
        format!("'{}'", s.replace('\'', "'\\''"))
    }

    fn spawn_elevated(sock: &Path, token: &str) -> Result<std::process::Child> {
        let exe = std::env::current_exe()?;
        #[cfg(target_os = "macos")]
        {
            let cmd = format!(
                "{} --helper-connect {} {}",
                shell_quote(&exe.to_string_lossy()),
                shell_quote(&sock.to_string_lossy()),
                token
            );
            // Testo della richiesta nella lingua dell'interfaccia (impostato da `set_ui_strings`).
            let prompt = crate::i18n::ui(
                "auth.prompt",
                "Kripta richiede l'autorizzazione di un amministratore per accedere all'unità.",
            );
            let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
            let applescript = format!(
                "do shell script \"{}\" with administrator privileges with prompt \"{}\"",
                esc(&cmd),
                esc(&prompt)
            );
            Ok(crate::util::command("/usr/bin/osascript").args(["-e", &applescript]).spawn()?)
        }
        #[cfg(target_os = "linux")]
        {
            let _ = shell_quote;
            Ok(crate::util::command("pkexec")
                .arg(exe)
                .args(["--helper-connect", &sock.to_string_lossy(), token])
                .spawn()
                .context(m!("err.tool_missing", "pkexec"))?)
        }
    }

    fn serve_stream(stream: UnixStream, peer: Option<(u32, u32)>) -> Result<()> {
        let w = stream.try_clone()?;
        serve_rw(stream, w, peer)
    }

    /// Helper elevato su richiesta: si collega all'interfaccia ed esegue una richiesta.
    /// `disclaimed`: già rilanciato come responsabile di sé stesso (macOS).
    pub fn helper_connect(sock: &str, token: &str, disclaimed: bool) -> Result<()> {
        if !crate::util::is_elevated() {
            bail!("l'helper deve essere eseguito come root");
        }
        // macOS: lanciato dalla finestra di autorizzazione, il processo ha come «responsabile»
        // `authtrampoline` di sistema, e la protezione della privacy (TCC) gli nega l'accesso ai
        // dischi anche se Kripta ha l'«Accesso completo al disco». Rilanciandosi come responsabile
        // di sé stesso, macOS applica i permessi di Kripta (ereditati anche da VeraCrypt).
        #[cfg(target_os = "macos")]
        if !disclaimed {
            match respawn_disclaimed(sock, token) {
                Ok(code) => std::process::exit(code),
                Err(e) => eprintln!("rilancio dell'helper non riuscito, continuo: {e:#}"),
            }
        }
        let _ = disclaimed;
        // anche senza servizio installato: file con il token resi privati al primo uso elevato
        let _ = crate::config::protect_installed();
        let mut s = UnixStream::connect(sock)?;
        s.write_all(format!("{token}\n").as_bytes())?;
        serve_stream(s, None)
    }

    /// Rilancia l'helper con `responsibility_spawnattrs_setdisclaim` e ne attende la fine.
    #[cfg(target_os = "macos")]
    fn respawn_disclaimed(sock: &str, token: &str) -> Result<i32> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        extern "C" {
            // libsystem (macOS 10.14+): il processo creato diventa responsabile di sé stesso.
            fn responsibility_spawnattrs_setdisclaim(attrs: *mut libc::posix_spawnattr_t, disclaim: libc::c_int) -> libc::c_int;
        }
        let exe = CString::new(std::env::current_exe()?.as_os_str().as_bytes())?;
        let args = [exe.clone(), CString::new("--helper-connect")?, CString::new(sock)?, CString::new(token)?, CString::new("--disclaimed")?];
        let mut argv: Vec<*mut libc::c_char> = args.iter().map(|a| a.as_ptr() as *mut _).collect();
        argv.push(std::ptr::null_mut());
        let env: Vec<CString> = std::env::vars_os()
            .filter_map(|(k, v)| {
                let mut b = k.as_bytes().to_vec();
                b.push(b'=');
                b.extend_from_slice(v.as_bytes());
                CString::new(b).ok()
            })
            .collect();
        let mut envp: Vec<*mut libc::c_char> = env.iter().map(|a| a.as_ptr() as *mut _).collect();
        envp.push(std::ptr::null_mut());
        unsafe {
            let mut attr: libc::posix_spawnattr_t = std::ptr::null_mut();
            if libc::posix_spawnattr_init(&mut attr) != 0 {
                bail!("posix_spawnattr_init");
            }
            let r = responsibility_spawnattrs_setdisclaim(&mut attr, 1);
            if r != 0 {
                libc::posix_spawnattr_destroy(&mut attr);
                bail!("responsibility_spawnattrs_setdisclaim: {r}");
            }
            let mut pid: libc::pid_t = 0;
            let r = libc::posix_spawn(&mut pid, exe.as_ptr(), std::ptr::null(), &attr, argv.as_ptr(), envp.as_ptr());
            libc::posix_spawnattr_destroy(&mut attr);
            if r != 0 {
                bail!("posix_spawn: {}", std::io::Error::from_raw_os_error(r));
            }
            let mut status = 0;
            loop {
                if libc::waitpid(pid, &mut status, 0) == pid {
                    break;
                }
                if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    bail!("waitpid: {}", std::io::Error::last_os_error());
                }
            }
            Ok(if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 1 })
        }
    }

    fn peer_cred(s: &UnixStream) -> Option<(u32, u32)> {
        use std::os::unix::io::AsRawFd;
        let fd = s.as_raw_fd();
        #[cfg(target_os = "linux")]
        unsafe {
            let mut cred: libc::ucred = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            if libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut _, &mut len) == 0 {
                return Some((cred.uid, cred.gid));
            }
            None
        }
        #[cfg(target_os = "macos")]
        unsafe {
            let mut uid = 0;
            let mut gid = 0;
            if libc::getpeereid(fd, &mut uid, &mut gid) == 0 {
                return Some((uid, gid));
            }
            None
        }
    }

    /// Servizio di sistema (systemd / launchd).
    pub fn service() -> Result<()> {
        if !crate::util::is_elevated() {
            bail!("il servizio deve essere eseguito come root");
        }
        let path = PathBuf::from(SERVICE_SOCKET);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).context("bind del socket di servizio")?;
        if let Err(e) = crate::config::protect_installed() {
            eprintln!("protezione della configurazione: {e:#}");
        }
        crate::engine::reapply_loop();
        // Accessibile agli utenti locali; le operazioni sono comunque limitate a
        // dischi non di sistema e l'identità viene verificata dal kernel.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))?;
        eprintln!("Kripta helper in ascolto su {}", path.display());
        for s in listener.incoming() {
            let Ok(s) = s else { continue };
            let peer = peer_cred(&s);
            std::thread::spawn(move || {
                if let Err(e) = serve_stream(s, peer) {
                    eprintln!("richiesta fallita: {e:#}");
                }
            });
        }
        Ok(())
    }
}

#[cfg(windows)]
pub mod win {
    //! Named pipe del servizio `KriptaHelper`.
    use super::*;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    pub const PIPE: &str = r"\\.\pipe\kripta-helper";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Il servizio è in ascolto?
    pub fn available() -> bool {
        std::path::Path::new(PIPE).exists()
    }

    pub fn run(req: &Request, on_progress: &dyn Fn(&str, f64, &str)) -> Result<serde_json::Value> {
        let f = std::fs::OpenOptions::new().read(true).write(true).open(PIPE).map_err(|_| anyhow::anyhow!(m!("err.need_service")))?;
        let w = f.try_clone()?;
        exchange_rw(w, f, req, on_progress)
    }

    /// Ciclo del servizio: un'istanza della pipe per connessione, un thread per richiesta.
    pub fn serve_forever() -> Result<()> {
        // SYSTEM e Administrators: controllo completo; utenti autenticati: lettura/scrittura.
        let sddl = wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)");
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } == 0 {
            bail!("descrittore di sicurezza della pipe: errore {}", unsafe { GetLastError() });
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let name = wide(PIPE);
        if let Err(e) = crate::config::protect_installed() {
            eprintln!("protezione della configurazione: {e:#}");
        }
        crate::engine::reapply_loop();
        loop {
            let h = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    64 * 1024,
                    64 * 1024,
                    0,
                    &sa,
                )
            };
            if h == INVALID_HANDLE_VALUE {
                let e = unsafe { GetLastError() };
                unsafe { LocalFree(sd as _) };
                bail!("creazione della pipe: errore {e}");
            }
            let connected = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) } != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            if !connected {
                unsafe { CloseHandle(h) };
                continue;
            }
            let file = unsafe { std::fs::File::from_raw_handle(h as _) };
            std::thread::spawn(move || {
                let Ok(w) = file.try_clone() else { return };
                if let Err(e) = serve_rw(file, w, None) {
                    eprintln!("richiesta fallita: {e:#}");
                }
            });
        }
    }
}

use std::process::Command;

/// `Command` che su Windows non apre finestre di console.
pub fn command(program: &str) -> Command {
    #[allow(unused_mut)]
    let mut c = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    c
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

pub fn os_name() -> &'static str {
    if cfg!(windows) {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "Linux"
    }
}

pub fn hostname() -> String {
    gethostname::gethostname().to_string_lossy().into_owned()
}

pub fn username() -> String {
    std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_default()
}

/// Il processo corrente ha privilegi di amministratore/root?
pub fn is_elevated() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
    }
}

/// Cancella un file senza passare dal cestino: sovrascrive il contenuto con dati casuali, svuota il
/// file, lo rinomina e lo elimina. Su SSD e chiavette la sovrascrittura non garantisce la distruzione
/// fisica (il controller sposta i blocchi), per questo il file non deve contenere segreti duraturi.
pub fn secure_delete(path: &std::path::Path) -> anyhow::Result<()> {
    use rand::RngCore;
    use std::io::{Seek, SeekFrom, Write};
    let len = std::fs::metadata(path)?.len();
    {
        let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut left = len;
        f.seek(SeekFrom::Start(0))?;
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            rand::rngs::OsRng.fill_bytes(&mut buf[..n]);
            f.write_all(&buf[..n])?;
            left -= n as u64;
        }
        f.sync_all()?;
        f.set_len(0)?;
        f.sync_all()?;
    }
    // Il nome originale (es. "ACME-Amministrazione.kripta-config") non resta nella cartella.
    let tmp = path.with_file_name(format!(".{}", uuid::Uuid::new_v4().simple()));
    let target = if std::fs::rename(path, &tmp).is_ok() { tmp } else { path.to_path_buf() };
    std::fs::remove_file(&target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn secure_delete_removes_file() {
        let d = std::env::temp_dir().join(format!("kripta-del-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("ACME.kripta-config");
        std::fs::write(&f, b"segreto").unwrap();
        super::secure_delete(&f).unwrap();
        assert!(!f.exists());
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
        std::fs::remove_dir_all(&d).unwrap();
    }
}

/// Esegue questo stesso programma con `args` come amministratore, chiedendo ogni volta
/// l'autorizzazione all'utente (finestra di macOS, pkexec, UAC) senza passare dal servizio
/// privilegiato, e ne attende la fine. `prompt`: testo della richiesta (macOS).
/// Errore `err.auth_cancelled` se l'utente rifiuta.
pub fn run_self_elevated(args: &[String], prompt: &str) -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    #[cfg(target_os = "macos")]
    {
        let q = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        let mut cmd = q(&exe.to_string_lossy());
        for a in args {
            cmd.push(' ');
            cmd.push_str(&q(a));
        }
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!("do shell script \"{}\" with administrator privileges with prompt \"{}\"", esc(&cmd), esc(prompt));
        let st = command("/usr/bin/osascript").args(["-e", &script]).output()?;
        if !st.status.success() {
            // -128: l'utente ha annullato la finestra di autorizzazione
            let err = String::from_utf8_lossy(&st.stderr);
            if err.contains("-128") {
                anyhow::bail!(crate::m!("err.auth_cancelled"));
            }
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let _ = prompt;
        let st = command("pkexec").arg(&exe).args(args).status().map_err(|_| anyhow::anyhow!(crate::m!("err.tool_missing", "pkexec")))?;
        // 126/127: autorizzazione rifiutata o annullata
        if matches!(st.code(), Some(126) | Some(127)) {
            anyhow::bail!(crate::m!("err.auth_cancelled"));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
        use windows_sys::Win32::System::Threading::{WaitForSingleObject, INFINITE};
        use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
        let _ = prompt;
        let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
        let params: Vec<String> = args.iter().map(|a| format!("\"{}\"", a.replace('"', ""))).collect();
        let (verb, file, par) = (wide("runas"), wide(&exe.to_string_lossy()), wide(&params.join(" ")));
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = par.as_ptr();
        info.nShow = 0; // SW_HIDE
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            if unsafe { GetLastError() } == ERROR_CANCELLED {
                anyhow::bail!(crate::m!("err.auth_cancelled"));
            }
            anyhow::bail!("avvio come amministratore non riuscito (errore {})", unsafe { GetLastError() });
        }
        if !info.hProcess.is_null() {
            unsafe {
                WaitForSingleObject(info.hProcess, INFINITE);
                CloseHandle(info.hProcess);
            }
        }
        Ok(())
    }
}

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

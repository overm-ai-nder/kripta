//! Archivio dei segreti della postazione, accessibile solo al servizio privilegiato di Kripta
//! (fase 4): chiave privata mTLS della postazione, cache dello sblocco automatico, keyfile.
//!
//! | sistema | archivio                                                                         |
//! |---------|----------------------------------------------------------------------------------|
//! | macOS   | file 0600 in `/Library/Application Support/Kripta/secrets` (0700, root)          |
//! |         | (fino alla 2.1.2 Portachiavi di Sistema: migrato al primo uso, vedi `keychain`)  |
//! | Windows | **DPAPI** con ambito macchina + file in `%ProgramData%\Kripta\secrets` con ACL    |
//! |         | ristretta a SYSTEM e Administrators                                              |
//! | Linux   | **systemd-creds** (cifrato con il TPM2 se presente, altrimenti con la chiave     |
//! |         | dell'host) in `/etc/kripta/secrets` (0700); senza systemd-creds file 0600         |
//!
//! Gli utenti locali senza diritti di amministratore non possono leggere questi segreti: le
//! chiamate al server che li richiedono passano tutte dal servizio privilegiato.

use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use zeroize::Zeroizing;

fn dir() -> PathBuf {
    crate::config::dir().join("secrets")
}

fn ensure_dir() -> Result<PathBuf> {
    let d = dir();
    std::fs::create_dir_all(&d)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    win::restrict(&d);
    Ok(d)
}

fn valid(name: &str) -> Result<()> {
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        bail!("nome di segreto non valido");
    }
    Ok(())
}

/// Archivio effettivamente in uso su questa postazione (per le Impostazioni e la documentazione).
pub fn backend() -> &'static str {
    #[cfg(windows)]
    return "dpapi";
    #[cfg(target_os = "linux")]
    if creds::usable() {
        return "systemd-creds";
    }
    #[allow(unreachable_code)]
    "file"
}

pub fn put(name: &str, data: &[u8]) -> Result<()> {
    valid(name)?;
    let d = ensure_dir()?;
    #[cfg(target_os = "macos")]
    {
        write_file(&d.join(format!("{name}.secret")), data)?;
        // Un eventuale elemento del vecchio portachiavi non deve più prevalere sul file.
        if keychain::usable() {
            keychain::delete(name);
        }
        return Ok(());
    }
    #[cfg(windows)]
    return write_file(&d.join(format!("{name}.dpapi")), &win::protect(data)?);
    #[cfg(target_os = "linux")]
    if creds::usable() {
        return creds::put(&d, name, data);
    }
    #[allow(unreachable_code)]
    write_file(&d.join(format!("{name}.secret")), data)
}

pub fn get(name: &str) -> Option<Zeroizing<Vec<u8>>> {
    valid(name).ok()?;
    let d = dir();
    #[cfg(target_os = "macos")]
    {
        if let Ok(v) = std::fs::read(d.join(format!("{name}.secret"))) {
            return Some(Zeroizing::new(v));
        }
        // Migrazione dal Portachiavi di Sistema (fino alla 2.1.2), finché l'elemento è leggibile.
        if keychain::usable() {
            let v = keychain::get(name)?;
            if put(name, &v).is_ok() {
                keychain::delete(name);
            }
            return Some(v);
        }
        return None;
    }
    #[cfg(windows)]
    return win::unprotect(&std::fs::read(d.join(format!("{name}.dpapi"))).ok()?).ok();
    #[cfg(target_os = "linux")]
    if creds::usable() {
        if let Some(v) = creds::get(&d, name) {
            return Some(v);
        }
    }
    #[allow(unreachable_code)]
    std::fs::read(d.join(format!("{name}.secret"))).ok().map(Zeroizing::new)
}

pub fn delete(name: &str) {
    if valid(name).is_err() {
        return;
    }
    #[cfg(target_os = "macos")]
    if keychain::usable() {
        keychain::delete(name);
    }
    let d = dir();
    for ext in ["secret", "dpapi", "cred"] {
        let p = d.join(format!("{name}.{ext}"));
        if p.exists() {
            let _ = crate::util::secure_delete(&p);
        }
    }
}

/// Nomi dei segreti presenti (per la disinstallazione: keyfile da mettere al sicuro).
pub fn list() -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir())
        .map(|r| {
            r.filter_map(|e| e.ok())
                .filter_map(|e| {
                    let p = e.path();
                    let ext = p.extension()?.to_str()?;
                    matches!(ext, "secret" | "dpapi" | "cred").then(|| p.file_stem()?.to_str().map(str::to_string)).flatten()
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out.dedup();
    out
}

/// File temporaneo nella cartella dei segreti (per passare un keyfile a VeraCrypt), cancellato in
/// modo sicuro quando esce di scena.
pub struct TempSecret(pub PathBuf);

impl Drop for TempSecret {
    fn drop(&mut self) {
        let _ = crate::util::secure_delete(&self.0);
    }
}

pub fn temp_file(data: &[u8]) -> Result<TempSecret> {
    let p = ensure_dir()?.join(format!("tmp-{}.key", uuid::Uuid::new_v4().simple()));
    write_file(&p, data)?;
    Ok(TempSecret(p))
}

fn write_file(p: &std::path::Path, data: &[u8]) -> Result<()> {
    let tmp = p.with_extension("tmp");
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).with_context(|| format!("scrittura di {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, p)?;
    Ok(())
}

#[cfg(target_os = "macos")]
mod keychain {
    //! Portachiavi di Sistema, usato fino alla 2.1.2: ora serve solo a migrare i segreti nei file.
    //!
    //! Abbandonato perché l'ACL di ogni elemento autorizza solo l'eseguibile che l'ha creato,
    //! identificato dal cdhash: Kripta ha una firma ad hoc, quindi ogni aggiornamento cambia il
    //! cdhash e i segreti salvati dalla versione precedente diventano illeggibili (e non si possono
    //! nemmeno sostituire: "The specified item already exists in the keychain").
    use super::*;
    use security_framework::os::macos::keychain::SecKeychain;

    const PATH: &str = "/Library/Keychains/System.keychain";
    const ACCOUNT: &str = "kripta";

    fn service(name: &str) -> String {
        format!("com.kripta.{name}")
    }

    pub fn usable() -> bool {
        // Nei test e quando l'app non è root si usa il file (il portachiavi di sistema chiederebbe
        // credenziali di amministratore).
        !cfg!(test) && crate::util::is_elevated() && std::path::Path::new(PATH).exists()
    }

    fn open() -> Result<SecKeychain> {
        Ok(SecKeychain::open(PATH)?)
    }

    pub fn get(name: &str) -> Option<Zeroizing<Vec<u8>>> {
        get_in(&open().ok()?, name)
    }
    pub fn delete(name: &str) {
        if let Ok(k) = open() {
            delete_in(&k, name);
        }
    }

    #[cfg_attr(not(test), allow(dead_code))] // solo nel test: oggi si scrive nei file
    pub(super) fn put_in(k: &SecKeychain, name: &str, data: &[u8]) -> Result<()> {
        delete_in(k, name);
        k.set_generic_password(&service(name), ACCOUNT, data).context("Portachiavi di Sistema")?;
        Ok(())
    }
    pub(super) fn get_in(k: &SecKeychain, name: &str) -> Option<Zeroizing<Vec<u8>>> {
        let (pw, _) = k.find_generic_password(&service(name), ACCOUNT).ok()?;
        Some(Zeroizing::new(pw.as_ref().to_vec()))
    }
    pub(super) fn delete_in(k: &SecKeychain, name: &str) {
        if let Ok((_, item)) = k.find_generic_password(&service(name), ACCOUNT) {
            item.delete();
        }
    }
}

#[cfg(target_os = "linux")]
mod creds {
    //! systemd-creds: cifratura legata alla macchina (TPM2 se disponibile).
    use super::*;
    use std::io::Write;
    use std::process::Stdio;

    pub fn usable() -> bool {
        !cfg!(test)
            && crate::util::is_elevated()
            && ["/usr/bin/systemd-creds", "/bin/systemd-creds"].iter().any(|p| std::path::Path::new(p).exists())
    }

    pub fn put(d: &std::path::Path, name: &str, data: &[u8]) -> Result<()> {
        let out = d.join(format!("{name}.cred"));
        let mut c = std::process::Command::new("systemd-creds")
            .args(["encrypt", "--with-key=auto", &format!("--name={name}"), "-"])
            .arg(&out)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("systemd-creds")?;
        c.stdin.take().unwrap().write_all(data)?;
        let o = c.wait_with_output()?;
        if !o.status.success() {
            // Sistemi senza chiave dell'host inizializzata: si ripiega sul file 0600.
            return write_file(&d.join(format!("{name}.secret")), data);
        }
        let _ = std::fs::remove_file(d.join(format!("{name}.secret")));
        Ok(())
    }

    pub fn get(d: &std::path::Path, name: &str) -> Option<Zeroizing<Vec<u8>>> {
        let p = d.join(format!("{name}.cred"));
        if !p.exists() {
            return None;
        }
        let o = std::process::Command::new("systemd-creds")
            .args(["decrypt", &format!("--name={name}")])
            .arg(&p)
            .arg("-")
            .stderr(Stdio::null())
            .output()
            .ok()?;
        o.status.success().then(|| Zeroizing::new(o.stdout))
    }
}

/// ACL di un singolo file con segreti: solo SYSTEM e Administrators, senza ereditarietà.
#[cfg(windows)]
pub fn restrict_file(p: &std::path::Path) {
    let _ = crate::util::command("icacls.exe")
        .arg(p)
        .args(["/inheritance:r", "/grant:r", "*S-1-5-18:F", "/grant:r", "*S-1-5-32-544:F", "/q"])
        .output();
}

#[cfg(windows)]
mod win {
    use super::*;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};

    /// ACL della cartella dei segreti: solo SYSTEM e Administrators, senza ereditarietà.
    pub fn restrict(d: &std::path::Path) {
        let _ = crate::util::command("icacls.exe")
            .arg(d)
            .args(["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "/q"])
            .output();
    }

    fn blob(d: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB { cbData: d.len() as u32, pbData: d.as_ptr() as *mut u8 }
    }

    pub fn protect(data: &[u8]) -> Result<Vec<u8>> {
        let input = blob(data);
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        let ok = unsafe {
            CryptProtectData(&input, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 {
            bail!("DPAPI: cifratura non riuscita");
        }
        let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
        unsafe { LocalFree(out.pbData as _) };
        Ok(v)
    }

    pub fn unprotect(data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let input = blob(data);
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        let ok = unsafe {
            CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 {
            bail!("DPAPI: decifratura non riuscita");
        }
        let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
        unsafe {
            std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
            LocalFree(out.pbData as _);
        }
        Ok(Zeroizing::new(v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // KRIPTA_CONFIG vale solo nelle build di sviluppo.
    #[cfg(debug_assertions)]
    #[test]
    fn file_backend_roundtrip() {
        let _l = crate::config::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("kripta-sec-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&root).unwrap();
        std::env::set_var("KRIPTA_CONFIG", root.join("kripta.toml"));
        put("prova", b"segreto").unwrap();
        assert_eq!(get("prova").unwrap().as_slice(), b"segreto");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(dir().join("prova.secret")).unwrap().permissions().mode();
            assert_eq!(m & 0o077, 0, "il file dei segreti non deve essere leggibile da altri");
            assert_eq!(std::fs::metadata(dir()).unwrap().permissions().mode() & 0o077, 0);
        }
        delete("prova");
        assert!(get("prova").is_none());
        assert!(put("../fuori", b"x").is_err());
        std::env::remove_var("KRIPTA_CONFIG");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Portachiavi macOS reale (file temporaneo, non quello di sistema): stesse funzioni usate per
    /// il Portachiavi di Sistema.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_keychain_roundtrip() {
        use security_framework::os::macos::keychain::CreateOptions;
        let p = std::env::temp_dir().join(format!("kripta-test-{}.keychain", uuid::Uuid::new_v4().simple()));
        let mut k = CreateOptions::new().password("prova-portachiavi").create(&p).unwrap();
        k.unlock(Some("prova-portachiavi")).unwrap();
        keychain::put_in(&k, "device-key", b"chiave-1").unwrap();
        keychain::put_in(&k, "device-key", b"chiave-2").unwrap();
        assert_eq!(keychain::get_in(&k, "device-key").unwrap().as_slice(), b"chiave-2");
        keychain::delete_in(&k, "device-key");
        assert!(keychain::get_in(&k, "device-key").is_none());
        drop(k);
        let _ = std::fs::remove_file(&p);
    }
}

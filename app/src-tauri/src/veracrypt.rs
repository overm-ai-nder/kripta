//! Pilotaggio di VeraCrypt (motore di cifratura cross-platform).
//!
//! * Linux/macOS: `veracrypt --text` con password passata su stdin (`--stdin`),
//!   mai sulla riga di comando.
//! * Windows: `VeraCrypt.exe` per montare/smontare. La creazione di volumi su
//!   partizione da riga di comando non è supportata da "VeraCrypt Format.exe",
//!   per cui su Windows il header viene scritto da Kripta (formato identico) e
//!   VeraCrypt viene usato per montare e formattare il volume.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::io::Write;
use std::path::PathBuf;
use std::process::Stdio;

#[derive(Debug, Clone, Serialize)]
pub struct VeraCryptInfo {
    pub found: bool,
    pub path: String,
    pub version: String,
}

fn candidates() -> Vec<PathBuf> {
    let mut v = vec![];
    #[cfg(target_os = "macos")]
    v.push("/Applications/VeraCrypt.app/Contents/MacOS/VeraCrypt".into());
    #[cfg(target_os = "linux")]
    {
        v.push("/usr/bin/veracrypt".into());
        v.push("/usr/local/bin/veracrypt".into());
    }
    #[cfg(windows)]
    {
        for var in ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"] {
            if let Ok(p) = std::env::var(var) {
                v.push(PathBuf::from(p).join("VeraCrypt").join("VeraCrypt.exe"));
            }
        }
    }
    v
}

pub fn locate(override_path: &str) -> Option<PathBuf> {
    if !override_path.is_empty() {
        let p = PathBuf::from(override_path);
        return p.exists().then_some(p);
    }
    candidates().into_iter().find(|p| p.exists())
}

pub fn info(override_path: &str) -> VeraCryptInfo {
    match locate(override_path) {
        None => VeraCryptInfo { found: false, path: String::new(), version: String::new() },
        Some(p) => {
            let version = installed_version(&p);
            VeraCryptInfo { found: true, path: p.to_string_lossy().into_owned(), version }
        }
    }
}

/// Versione installata ("1.26.24"), letta senza avviare l'interfaccia di VeraCrypt.
fn installed_version(p: &std::path::Path) -> String {
    #[cfg(target_os = "macos")]
    {
        // .../VeraCrypt.app/Contents/MacOS/VeraCrypt → .../Contents/Info.plist
        if let Some(contents) = p.parent().and_then(|d| d.parent()) {
            if let Ok(v) = plist::Value::from_file(contents.join("Info.plist")) {
                if let Some(s) = v.as_dictionary().and_then(|d| d.get("CFBundleShortVersionString")).and_then(|s| s.as_string()) {
                    return s.trim().to_string();
                }
            }
        }
    }
    #[cfg(unix)]
    {
        let out = crate::util::command(&p.to_string_lossy())
            .args(["--text", "--version"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        out.trim_start_matches("VeraCrypt").trim().to_string()
    }
    #[cfg(windows)]
    {
        let ps = format!("(Get-Item -LiteralPath '{}').VersionInfo.ProductVersion", p.to_string_lossy().replace('\'', "''"));
        crate::util::command("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    }
}

/// Parametri del volume per VeraCrypt (profilo Kripta, keyfile, sola lettura).
#[derive(Debug, Clone, Default)]
pub struct VolOpts {
    /// Nome VeraCrypt dell'algoritmo (solo creazione su Linux/macOS).
    #[cfg_attr(windows, allow(dead_code))]
    pub encryption: String,
    pub pim: u32,
    /// Percorso di un keyfile temporaneo (cartella dei segreti, rimosso dopo l'uso).
    pub keyfile: Option<String>,
    pub readonly: bool,
}

/// Esegue VeraCrypt passando `stdin_data` sullo standard input.
fn run(vc: &PathBuf, args: &[String], stdin_data: Option<&str>) -> Result<String> {
    let mut child = crate::util::command(&vc.to_string_lossy())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context(m!("err.vc_start"))?;
    {
        let mut stdin = child.stdin.take().unwrap();
        if let Some(d) = stdin_data {
            stdin.write_all(d.as_bytes())?;
            stdin.write_all(b"\n")?;
        }
    }
    let out = child.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("VeraCrypt: {}", if err.trim().is_empty() { stdout.trim() } else { err.trim() });
    }
    Ok(stdout)
}

/// Linux/macOS: crea un volume VeraCrypt normale sull'intero dispositivo.
/// Il riempimento casuale dell'area dati è già stato eseguito da Kripta, per
/// questo si usa la formattazione rapida.
#[cfg(unix)]
pub fn create(vc: &PathBuf, device: &str, password: &str, o: &VolOpts) -> Result<()> {
    let mut args: Vec<String> = ["--text", "--non-interactive", "--stdin", "--create", device, "--volume-type=normal"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    args.push(format!("--encryption={}", if o.encryption.is_empty() { "AES" } else { &o.encryption }));
    args.push("--hash=SHA-512".into());
    args.push("--filesystem=exFAT".into());
    args.push(format!("--pim={}", o.pim));
    args.push(format!("--keyfiles={}", o.keyfile.as_deref().unwrap_or("")));
    args.push("--random-source=/dev/urandom".into());
    args.push("--quick".into());
    run(vc, &args, Some(password))?;
    Ok(())
}

/// Monta il volume. Restituisce il punto di montaggio effettivo.
#[cfg(unix)]
pub fn mount(vc: &PathBuf, device: &str, password: &str, mount_point: &str, uid: u32, gid: u32, o: &VolOpts) -> Result<String> {
    std::fs::create_dir_all(mount_point).ok();
    let mut args: Vec<String> = ["--text", "--non-interactive", "--stdin", "--mount", device, mount_point, "--hash=SHA-512"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    args.push(format!("--pim={}", o.pim));
    args.push(format!("--keyfiles={}", o.keyfile.as_deref().unwrap_or("")));
    args.push("--protect-hidden=no".into());
    if o.readonly {
        args.push("--mount-options=ro".into());
    }
    if cfg!(target_os = "linux") && uid != 0 {
        args.push(format!("--fs-options=uid={uid},gid={gid},umask=077"));
    }
    run(vc, &args, Some(password))?;
    Ok(mount_point.to_string())
}

#[cfg(unix)]
pub fn dismount(vc: &PathBuf, mount_point: &str) -> Result<()> {
    let args: Vec<String> =
        ["--text", "--non-interactive", "--dismount", mount_point].iter().map(|s| s.to_string()).collect();
    run(vc, &args, None)?;
    let _ = std::fs::remove_dir(mount_point);
    Ok(())
}

#[cfg(windows)]
pub fn free_drive_letter() -> Option<char> {
    ('D'..='Z').rev().find(|l| !std::path::Path::new(&format!("{l}:\\")).exists())
}

/// Windows: monta su una lettera libera. Restituisce "X:\".
#[cfg(windows)]
pub fn mount(vc: &PathBuf, device: &str, password: &str, o: &VolOpts) -> Result<String> {
    let letter = free_drive_letter().context(m!("err.no_drive_letter"))?;
    let mut args: Vec<String> = vec![
        "/v".into(),
        device.into(),
        "/l".into(),
        letter.to_string(),
        "/p".into(),
        password.into(),
        "/hash".into(),
        "sha512".into(),
        "/m".into(),
        "rm".into(),
        "/q".into(),
        "/s".into(),
    ];
    if o.pim > 0 {
        args.extend(["/pim".into(), o.pim.to_string()]);
    }
    if let Some(k) = &o.keyfile {
        args.extend(["/k".into(), k.clone()]);
    }
    if o.readonly {
        args.extend(["/m".into(), "ro".into()]);
    }
    run(vc, &args, None)?;
    let root = format!("{letter}:\\");
    for _ in 0..40 {
        if std::path::Path::new(&root).exists() {
            return Ok(root);
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    bail!(m!("err.vc_mount_failed"))
}

#[cfg(windows)]
pub fn dismount(vc: &PathBuf, mount_point: &str) -> Result<()> {
    let letter = mount_point.chars().next().context("lettera non valida")?;
    let args: Vec<String> = vec!["/d".into(), letter.to_string(), "/f".into(), "/q".into(), "/s".into()];
    run(vc, &args, None)?;
    Ok(())
}

/// Windows: formatta in exFAT un volume VeraCrypt appena montato.
#[cfg(windows)]
pub fn format_exfat(root: &str, label: &str) -> Result<()> {
    let drive = &root[..2];
    let label: String = label.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(11).collect();
    let label = if label.is_empty() { "KRIPTA".to_string() } else { label };
    let mut child = crate::util::command("format.com")
        .args([drive, "/FS:exFAT", "/Q", "/Y", &format!("/V:{label}")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context(m!("err.tool_missing", "format.com"))?;
    {
        // format chiede di premere INVIO per le unità rimovibili.
        let mut stdin = child.stdin.take().unwrap();
        let _ = stdin.write_all(b"\r\n\r\n");
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(m!("err.format_failed", String::from_utf8_lossy(&out.stdout).trim()));
    }
    Ok(())
}

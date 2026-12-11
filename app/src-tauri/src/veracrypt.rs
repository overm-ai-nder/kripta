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
    let r = run(vc, &args, Some(password));
    // macOS (FUSE-T): la formattazione monta il volume su un'area ausiliaria; se il processo resta
    // appeso, i montaggi successivi falliscono («could not verify all volume information»).
    #[cfg(target_os = "macos")]
    stale::reap(None);
    r.map(|_| ())
}

/// Monta il volume. Restituisce il punto di montaggio effettivo.
#[cfg(unix)]
pub fn mount(vc: &PathBuf, device: &str, password: &str, mount_point: &str, uid: u32, gid: u32, o: &VolOpts) -> Result<String> {
    // Unità tolta senza bloccarla: il montaggio precedente resta appeso sullo stesso punto e
    // VeraCrypt rifiuta di montare (o di elencare i volumi). Si libera prima di procedere.
    clear_stale(vc, mount_point);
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
    if let Err(e) = run(vc, &args, None) {
        // Unità già tolta o volume ausiliario appeso: si forza; riuscito se il punto non è più montato.
        clear_stale(vc, mount_point);
        if stale::is_mounted(mount_point) {
            return Err(e);
        }
    }
    let _ = std::fs::remove_dir(mount_point);
    Ok(())
}

/// Nome dell'unità (etichetta exFAT): al massimo 11 caratteri, senza caratteri riservati.
pub fn volume_label(name: &str) -> String {
    let clean: String = name.chars().filter(|c| !c.is_control() && !"\"*/:<>?\\|".contains(*c)).collect();
    let mut out = String::new();
    for c in clean.trim().chars() {
        if out.encode_utf16().count() + c.len_utf16() > 11 {
            break;
        }
        out.push(c);
    }
    let out = out.trim().to_string();
    if out.is_empty() {
        "KRIPTA".into()
    } else {
        out
    }
}

/// Linux/macOS: dà il nome all'unità appena creata (VeraCrypt non imposta l'etichetta exFAT).
/// macOS: montaggio temporaneo e `diskutil rename`; Linux: volume aperto senza file system e
/// `exfatlabel` / `tune.exfat -L` sul dispositivo decifrato.
#[cfg(unix)]
pub fn set_label(vc: &PathBuf, device: &str, password: &str, o: &VolOpts, label: &str) -> Result<()> {
    let label = volume_label(label);
    #[cfg(target_os = "macos")]
    {
        let mp = format!("/Volumes/Kripta-nuova-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        mount(vc, device, password, &mp, 0, 0, o)?;
        let r = stale::run_timeout("/usr/sbin/diskutil", &["rename", &mp, &label], 60);
        let d = dismount(vc, &mp);
        r.context("diskutil rename")?;
        d
    }
    #[cfg(target_os = "linux")]
    {
        let mut args: Vec<String> =
            ["--text", "--non-interactive", "--stdin", "--mount", device, "--filesystem=none", "--hash=SHA-512"].iter().map(|s| s.to_string()).collect();
        args.push(format!("--pim={}", o.pim));
        args.push(format!("--keyfiles={}", o.keyfile.as_deref().unwrap_or("")));
        args.push("--protect-hidden=no".into());
        run(vc, &args, Some(password))?;
        let list = run(vc, &["--text".into(), "--non-interactive".into(), "--list".into(), "--verbose".into()], None).unwrap_or_default();
        let mapper = virtual_device(&list, device);
        let r = match &mapper {
            Some(m) => stale::run_timeout("exfatlabel", &[m, &label], 30).or_else(|| stale::run_timeout("tune.exfat", &["-L", &label, m], 30)),
            None => None,
        };
        let _ = run(vc, &["--text".into(), "--non-interactive".into(), "--dismount".into(), device.to_string()], None);
        r.map(|_| ()).context("exfatlabel")
    }
}

/// `veracrypt --list --verbose`: dispositivo decifrato ("Virtual Device") del volume `device`.
#[cfg(target_os = "linux")]
fn virtual_device(list: &str, device: &str) -> Option<String> {
    let mut vol = String::new();
    for l in list.lines() {
        let l = l.trim();
        if let Some(v) = l.strip_prefix("Volume:") {
            vol = v.trim().to_string();
        } else if let Some(d) = l.strip_prefix("Virtual Device:") {
            if vol == device {
                return Some(d.trim().to_string());
            }
        }
    }
    None
}

/// Libera `mount_point` da un montaggio rimasto (unità tolta senza bloccarla, processo appeso).
#[cfg(unix)]
fn clear_stale(vc: &PathBuf, mount_point: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = vc;
        stale::reap(Some(mount_point));
    }
    #[cfg(target_os = "linux")]
    {
        if !stale::is_mounted(mount_point) {
            return;
        }
        let args: Vec<String> =
            ["--text", "--non-interactive", "--dismount", "--force", mount_point].iter().map(|s| s.to_string()).collect();
        let _ = run(vc, &args, None);
        if stale::is_mounted(mount_point) {
            let _ = stale::run_timeout("umount", &["-l", mount_point], 10);
        }
    }
}

/// Montaggi e processi di VeraCrypt rimasti appesi (Linux/macOS).
#[cfg(unix)]
mod stale {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    /// Esegue un comando con un tempo massimo (un volume di rete appeso può bloccare umount).
    pub fn run_timeout(prog: &str, args: &[&str], secs: u64) -> Option<String> {
        let mut child = crate::util::command(prog).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
        let mut out = child.stdout.take()?;
        let reader = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = std::io::Read::read_to_string(&mut out, &mut s);
            s
        });
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            match child.try_wait() {
                Ok(Some(st)) => {
                    let s = reader.join().unwrap_or_default();
                    return st.success().then_some(s);
                }
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
    }

    /// Righe di `mount`: (sorgente, punto di montaggio).
    pub fn mounts() -> Vec<(String, String)> {
        let out = run_timeout("/sbin/mount", &[], 10).or_else(|| run_timeout("mount", &[], 10)).unwrap_or_default();
        out.lines().filter_map(parse_mount_line).collect()
    }

    pub fn parse_mount_line(l: &str) -> Option<(String, String)> {
        let (src, rest) = l.split_once(" on ")?;
        // macOS: "src on /punto (tipo, opzioni)"; Linux: "src on /punto type tipo (opzioni)".
        let mp = rest.rsplit_once(" type ").map(|(a, _)| a).or_else(|| rest.rsplit_once(" (").map(|(a, _)| a))?;
        Some((src.to_string(), mp.to_string()))
    }

    pub fn is_mounted(mount_point: &str) -> bool {
        let mp = mount_point.trim_end_matches('/');
        mounts().iter().any(|(_, m)| m == mp)
    }

    #[cfg(target_os = "macos")]
    struct Proc {
        pid: i32,
        ppid: i32,
        cmd: String,
    }

    #[cfg(target_os = "macos")]
    fn processes() -> Vec<Proc> {
        let out = run_timeout("/bin/ps", &["-axww", "-o", "pid=,ppid=,command="], 10).unwrap_or_default();
        out.lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace();
                let pid = it.next()?.parse().ok()?;
                let ppid = it.next()?.parse().ok()?;
                let cmd: Vec<&str> = it.collect();
                Some(Proc { pid, ppid, cmd: cmd.join(" ") })
            })
            .collect()
    }

    /// Processo VeraCrypt da chiudere? `--create` rimasto dopo la creazione; `--mount` del cui
    /// dispositivo non c'è più traccia, il cui punto non è più montato o che occupa `target`.
    #[cfg(target_os = "macos")]
    pub fn is_stale_vc(cmd: &str, target: Option<&str>, exists: &dyn Fn(&str) -> bool, mounted: &dyn Fn(&str) -> bool) -> Option<Option<String>> {
        if !cmd.contains("/VeraCrypt.app/Contents/MacOS/VeraCrypt") || !cmd.contains("--text") {
            return None;
        }
        let toks: Vec<&str> = cmd.split_whitespace().collect();
        let after = |flag: &str| toks.iter().position(|t| *t == flag).and_then(|i| toks.get(i + 1)).map(|s| s.to_string());
        if toks.contains(&"--create") {
            return Some(None);
        }
        if !toks.contains(&"--mount") {
            return None;
        }
        let dev = after("--mount")?;
        let mp = toks.iter().position(|t| *t == "--mount").and_then(|i| toks.get(i + 2)).filter(|s| s.starts_with('/')).map(|s| s.to_string());
        let mp_s = mp.clone().unwrap_or_default();
        let stale = !exists(&dev) || (!mp_s.is_empty() && !mounted(&mp_s)) || (target.is_some() && Some(mp_s.as_str()) == target);
        stale.then_some(mp)
    }

    /// macOS: chiude i montaggi appesi di VeraCrypt (con FUSE-T). Con `target`, anche quello che
    /// occupa quel punto di montaggio (l'utente sta sbloccando la stessa unità).
    #[cfg(target_os = "macos")]
    pub fn reap(target: Option<&str>) {
        let target = target.map(|t| t.trim_end_matches('/'));
        let ms = mounts();
        let mounted = |p: &str| ms.iter().any(|(_, m)| m == p);
        let exists = |d: &str| std::path::Path::new(d).exists();
        let procs = processes();
        let mut victims: Vec<i32> = vec![];
        for p in &procs {
            if let Some(mp) = is_stale_vc(&p.cmd, target, &exists, &mounted) {
                if let Some(mp) = mp.filter(|m| mounted(m)) {
                    let _ = run_timeout("/usr/sbin/diskutil", &["unmount", "force", &mp], 20);
                }
                victims.push(p.pid);
            }
        }
        // Anche i processi figli (go-nfsv4 di FUSE-T, il secondo processo di VeraCrypt).
        let mut i = 0;
        while i < victims.len() {
            let v = victims[i];
            for p in procs.iter().filter(|p| p.ppid == v) {
                if !victims.contains(&p.pid) {
                    victims.push(p.pid);
                }
            }
            i += 1;
        }
        if !victims.is_empty() {
            for v in &victims {
                unsafe { libc::kill(*v, libc::SIGTERM) };
            }
            std::thread::sleep(Duration::from_millis(1500));
            for v in &victims {
                unsafe { libc::kill(*v, libc::SIGKILL) };
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        sweep_aux();
        if let Some(t) = target {
            if mounted(t) && !is_mounted(t) {
                let _ = std::fs::remove_dir(t);
            }
        }
    }

    /// Aree ausiliarie di VeraCrypt senza più il loro servizio: immagini e montaggi orfani.
    #[cfg(target_os = "macos")]
    fn sweep_aux() {
        let live: Vec<String> = processes().into_iter().filter(|p| p.cmd.contains("go-nfsv4") || p.cmd.contains("/VeraCrypt.app/")).map(|p| p.cmd).collect();
        let served = |aux: &str| live.iter().any(|c| c.contains(aux));
        // Immagini collegate da un'area ausiliaria orfana.
        let info = run_timeout("/usr/bin/hdiutil", &["info"], 15).unwrap_or_default();
        let mut image: Option<String> = None;
        for l in info.lines() {
            if let Some(path) = l.strip_prefix("image-path").map(|r| r.trim_start_matches([' ', '\t', ':']).trim().to_string()) {
                image = Some(path);
            } else if l.starts_with("/dev/disk") {
                if let Some(img) = image.take() {
                    if let Some(aux) = aux_dir(&img) {
                        if !served(&aux) {
                            let dev = l.split_whitespace().next().unwrap_or_default().to_string();
                            let _ = run_timeout("/usr/bin/hdiutil", &["detach", "-force", &dev], 20);
                        }
                    }
                }
            }
        }
        for (_, mp) in mounts() {
            if mp.contains(".veracrypt_aux_mnt") && !served(&mp) {
                if run_timeout("/sbin/umount", &["-f", &mp], 15).is_none() {
                    let _ = run_timeout("/usr/sbin/diskutil", &["unmount", "force", &mp], 20);
                }
                let _ = std::fs::remove_dir(&mp);
                if let Some(parent) = std::path::Path::new(&mp).parent() {
                    let _ = std::fs::remove_dir(parent);
                }
            }
        }
    }

    /// ".../.veracrypt_aux_mnt-XXXX/volume.dmg" → ".../.veracrypt_aux_mnt-XXXX".
    #[cfg(target_os = "macos")]
    fn aux_dir(image_path: &str) -> Option<String> {
        let i = image_path.find(".veracrypt_aux_mnt")?;
        let end = image_path[i..].find('/').map(|j| i + j).unwrap_or(image_path.len());
        Some(image_path[..end].to_string())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn labels() {
            assert_eq!(crate::veracrypt::volume_label("  Lavoro 2026  "), "Lavoro 2026");
            assert_eq!(crate::veracrypt::volume_label("A:B/C*D?"), "ABCD");
            assert_eq!(crate::veracrypt::volume_label("NomeMoltoLungoDavvero"), "NomeMoltoLu");
            assert_eq!(crate::veracrypt::volume_label("àèìòù日本語ÄÖÜ"), "àèìòù日本語ÄÖÜ");
            assert_eq!(crate::veracrypt::volume_label(""), "KRIPTA");
            assert_eq!(crate::veracrypt::volume_label("<>|"), "KRIPTA");
        }

        #[test]
        fn mount_lines() {
            assert_eq!(
                parse_mount_line("/dev/disk5 on /Volumes/Kripta-215e7ddc (exfat, local, nodev, nosuid, noowners, noatime, fskit)"),
                Some(("/dev/disk5".into(), "/Volumes/Kripta-215e7ddc".into()))
            );
            assert_eq!(
                parse_mount_line("/dev/mapper/veracrypt1 on /media/anna/Kripta-1 (x) type exfat (rw,nosuid)"),
                Some(("/dev/mapper/veracrypt1".into(), "/media/anna/Kripta-1 (x)".into()))
            );
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn stale_processes() {
            let vc = "/Applications/VeraCrypt.app/Contents/MacOS/VeraCrypt --text --non-interactive --stdin";
            let exists = |d: &str| d == "/dev/disk6s2";
            let mounted = |m: &str| m == "/Volumes/Kripta-aaaa";
            // Unità tolta: il dispositivo non c'è più.
            let gone = format!("{vc} --mount /dev/disk4s2 /Volumes/Kripta-aaaa --hash=SHA-512");
            assert_eq!(is_stale_vc(&gone, None, &exists, &mounted), Some(Some("/Volumes/Kripta-aaaa".into())));
            // Montaggio sano: resta.
            let ok = format!("{vc} --mount /dev/disk6s2 /Volumes/Kripta-aaaa --hash=SHA-512");
            assert_eq!(is_stale_vc(&ok, None, &exists, &mounted), None);
            // Ma se si sta sbloccando proprio quel punto, va liberato.
            assert!(is_stale_vc(&ok, Some("/Volumes/Kripta-aaaa"), &exists, &mounted).is_some());
            // Creazione rimasta appesa.
            assert_eq!(is_stale_vc(&format!("{vc} --create /dev/disk6s2 --quick"), None, &exists, &mounted), Some(None));
            // Altri programmi: mai.
            assert_eq!(is_stale_vc("/usr/local/bin/go-nfsv4 --backend smb /x", None, &exists, &mounted), None);
            assert_eq!(aux_dir("/private/tmp/.veracrypt_aux_root_0-x/.veracrypt_aux_mnt-Y/volume.dmg").as_deref(), Some("/private/tmp/.veracrypt_aux_root_0-x/.veracrypt_aux_mnt-Y"));
        }
    }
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
    // FAT/exFAT su Windows: niente punteggiatura riservata.
    let label: String = volume_label(label).chars().filter(|c| !".,;+=[]".contains(*c)).collect();
    let label = if label.trim().is_empty() { "KRIPTA".to_string() } else { label };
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

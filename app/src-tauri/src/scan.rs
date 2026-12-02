//! Controllo antivirus rapido delle unità rimovibili (all'inserimento e dopo lo sblocco).
//!
//! «Rapido» significa che non si legge tutta la chiavetta:
//! 1. **Esplorazione limitata** (profondità, numero di voci, tempo): si raccolgono solo i file a rischio
//!    (eseguibili, script, collegamenti, documenti con macro, immagini disco, file con intestazione
//!    eseguibile anche se rinominati).
//! 2. **Controlli euristici** (sempre, anche senza motore): `autorun.inf`, collegamenti `.lnk` nella
//!    radice accanto a cartelle nascoste (schema dei worm USB), doppie estensioni (`fattura.pdf.exe`),
//!    caratteri di inversione del testo nel nome (U+202E, es. `fattura[RLO]fdp.exe`). Producono **avvisi**.
//! 3. **Motore antivirus** solo sui file a rischio: Microsoft Defender (`MpCmdRun.exe`, che mette in
//!    quarantena da solo) su Windows, ClamAV (`clamdscan` se il demone è attivo, altrimenti `clamscan`)
//!    su macOS e Linux. Produce **minacce**.
//!
//! Non sostituisce un antivirus residente: è un controllo aggiuntivo al momento dell'inserimento.

use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_DEPTH: usize = 6;
const MAX_ENTRIES: usize = 50_000;
const WALK_BUDGET: Duration = Duration::from_secs(20);
const MAX_ENGINE_FILES: usize = 2_000;
const MAX_FILE_SIZE: u64 = 200 * 1024 * 1024;

const RISKY_EXT: &[&str] = &[
    "exe", "dll", "scr", "com", "pif", "cpl", "sys", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "url",
    "msi", "msp", "jar", "inf", "reg", "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "doc", "xls", "ppt", "rtf", "iso", "img",
    "vhd", "vhdx", "sh", "command", "pkg", "dmg", "app", "py", "elf", "bin", "apk",
];
const DOC_EXT: &[&str] = &["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "txt", "zip", "rar", "mp4", "mp3"];
const EXEC_EXT: &[&str] = &["exe", "scr", "com", "pif", "bat", "cmd", "vbs", "js", "jse", "wsf", "hta", "lnk", "ps1", "msi", "jar", "app", "command", "sh"];

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Report {
    pub root: String,
    /// Motore usato ("Microsoft Defender", "ClamAV 1.4.1/27470", "" = solo controlli euristici).
    pub engine: String,
    pub engine_error: String,
    pub entries_seen: usize,
    pub files_checked: usize,
    /// Rilevamenti del motore antivirus.
    pub threats: Vec<Finding>,
    /// Elementi sospetti secondo i controlli euristici.
    pub warnings: Vec<Finding>,
    /// L'esplorazione si è fermata per i limiti (unità molto grande): controllo parziale.
    pub truncated: bool,
    pub duration_ms: u64,
}

fn ext_of(p: &Path) -> String {
    p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default()
}

fn is_hidden(name: &str, _p: &Path) -> bool {
    if name.starts_with('.') {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if let Ok(m) = std::fs::metadata(_p) {
            return m.file_attributes() & 0x2 != 0;
        }
    }
    false
}

/// Intestazione eseguibile (PE "MZ", ELF, Mach-O, script con shebang) anche se l'estensione è innocua.
fn has_exec_magic(p: &Path) -> bool {
    use std::io::Read;
    let mut b = [0u8; 4];
    let Ok(mut f) = std::fs::File::open(p) else { return false };
    if f.read_exact(&mut b).is_err() {
        return false;
    }
    b[..2] == *b"MZ" || b == [0x7f, b'E', b'L', b'F'] || b == [0xcf, 0xfa, 0xed, 0xfe] || b == [0xca, 0xfe, 0xba, 0xbe] || b[..2] == *b"#!"
}

/// Avvisi euristici sul nome di un file.
pub fn name_warnings(name: &str) -> Option<String> {
    if name.chars().any(|c| matches!(c, '\u{202E}' | '\u{202D}' | '\u{2066}' | '\u{2067}' | '\u{2068}')) {
        return Some("⟦scan.w_rtlo⟧".into());
    }
    let lower = name.to_lowercase();
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() >= 3 {
        let (prev, last) = (parts[parts.len() - 2], parts[parts.len() - 1]);
        if EXEC_EXT.contains(&last) && DOC_EXT.contains(&prev) {
            return Some("⟦scan.w_double_ext⟧".into());
        }
    }
    None
}

/// Esplora l'unità: (file a rischio, avvisi, voci viste, troncato).
pub fn collect(root: &Path) -> (Vec<PathBuf>, Vec<Finding>, usize, bool) {
    let start = Instant::now();
    let mut risky = vec![];
    let mut warnings = vec![];
    let mut seen = 0usize;
    let mut truncated = false;
    let mut root_lnk = vec![];
    let mut root_hidden_dirs = 0;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            seen += 1;
            if seen > MAX_ENTRIES || start.elapsed() > WALK_BUDGET {
                truncated = true;
                break;
            }
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            // Cartelle di sistema dei volumi (cestino, indicizzazione) e risorse macOS.
            if depth == 0 && matches!(name.as_str(), "System Volume Information" | "$RECYCLE.BIN" | ".Spotlight-V100" | ".fseventsd" | ".Trashes") {
                continue;
            }
            if ft.is_dir() {
                if depth == 0 && is_hidden(&name, &p) {
                    root_hidden_dirs += 1;
                }
                if name.to_lowercase().ends_with(".app") {
                    risky.push(p.clone());
                }
                if depth + 1 < MAX_DEPTH {
                    stack.push((p, depth + 1));
                } else {
                    truncated = true;
                }
                continue;
            }
            if name.starts_with("._") {
                continue; // metadati AppleDouble
            }
            let ext = ext_of(&p);
            if depth == 0 && name.eq_ignore_ascii_case("autorun.inf") {
                warnings.push(Finding { path: p.display().to_string(), reason: "⟦scan.w_autorun⟧".into() });
            }
            if let Some(w) = name_warnings(&name) {
                warnings.push(Finding { path: p.display().to_string(), reason: w });
            }
            if depth == 0 && ext == "lnk" {
                root_lnk.push(p.clone());
            }
            let size = e.metadata().map(|m| m.len()).unwrap_or(0);
            if size > MAX_FILE_SIZE {
                continue;
            }
            if RISKY_EXT.contains(&ext.as_str()) || (size >= 4 && size < 50 * 1024 * 1024 && !DOC_EXT.contains(&ext.as_str()) && has_exec_magic(&p)) {
                risky.push(p);
            }
        }
        if truncated && (seen > MAX_ENTRIES || start.elapsed() > WALK_BUDGET) {
            break;
        }
    }
    // Schema dei worm USB: cartelle nascoste e collegamenti con lo stesso aspetto nella radice.
    if !root_lnk.is_empty() && root_hidden_dirs > 0 {
        for l in root_lnk {
            warnings.push(Finding { path: l.display().to_string(), reason: "⟦scan.w_lnk_worm⟧".into() });
        }
    }
    risky.truncate(MAX_ENGINE_FILES);
    (risky, warnings, seen, truncated)
}

// ---------------------------------------------------------------- motori

#[cfg(not(windows))]
fn find_tool(name: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    for d in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/usr/sbin", "/opt/local/bin"] {
        dirs.push(PathBuf::from(d));
    }
    // Per le prove: motore indicato esplicitamente.
    if let Some(p) = std::env::var_os(format!("KRIPTA_{}", name.to_uppercase())) {
        return Some(PathBuf::from(p));
    }
    dirs.into_iter().map(|d| d.join(name)).find(|p| p.is_file())
}

#[cfg(windows)]
fn defender() -> Option<PathBuf> {
    let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let platform = PathBuf::from(pd).join(r"Microsoft\Windows Defender\Platform");
    let mut best: Option<PathBuf> = None;
    if let Ok(rd) = std::fs::read_dir(&platform) {
        let mut v: Vec<PathBuf> = rd.flatten().map(|e| e.path().join("MpCmdRun.exe")).filter(|p| p.is_file()).collect();
        v.sort();
        best = v.pop();
    }
    best.or_else(|| {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        let p = PathBuf::from(pf).join(r"Windows Defender\MpCmdRun.exe");
        p.is_file().then_some(p)
    })
}

/// Nome del motore disponibile ("" se nessuno).
pub fn engine_name() -> String {
    #[cfg(windows)]
    {
        if defender().is_some() {
            return "Microsoft Defender".into();
        }
        String::new()
    }
    #[cfg(not(windows))]
    {
        let Some(c) = find_tool("clamscan") else { return String::new() };
        crate::util::command(&c.to_string_lossy())
            .arg("--version")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ClamAV".into())
    }
}

/// Esegue il motore sui file indicati: (motore, minacce, errore).
fn run_engine(files: &[PathBuf], root: &Path) -> (String, Vec<Finding>, String) {
    if files.is_empty() {
        return (engine_name(), vec![], String::new());
    }
    #[cfg(windows)]
    {
        let Some(mp) = defender() else { return (String::new(), vec![], String::new()) };
        let mut threats = vec![];
        let scan = |target: &Path| -> Result<bool, String> {
            let o = crate::util::command(&mp.to_string_lossy())
                .args(["-Scan", "-ScanType", "3", "-File"])
                .arg(target)
                .output()
                .map_err(|e| e.to_string())?;
            match o.status.code() {
                Some(0) => Ok(false),
                Some(2) => Ok(true),
                c => Err(format!("MpCmdRun: codice {c:?} {}", String::from_utf8_lossy(&o.stdout).lines().last().unwrap_or(""))),
            }
        };
        // Pochi file: uno per uno (si sa quale è infetto); molti: l'intera unità in un solo passaggio.
        if files.len() <= 100 {
            for f in files {
                match scan(f) {
                    Ok(true) => threats.push(Finding { path: f.display().to_string(), reason: "Microsoft Defender".into() }),
                    Ok(false) => {}
                    Err(e) => return ("Microsoft Defender".into(), threats, e),
                }
            }
        } else {
            match scan(root) {
                Ok(true) => threats.push(Finding { path: root.display().to_string(), reason: "Microsoft Defender".into() }),
                Ok(false) => {}
                Err(e) => return ("Microsoft Defender".into(), threats, e),
            }
        }
        ("Microsoft Defender".into(), threats, String::new())
    }
    #[cfg(not(windows))]
    {
        let _ = root;
        // clamdscan (demone già caricato, molto più veloce) se attivo, altrimenti clamscan.
        let clamd = find_tool("clamdscan").filter(|c| {
            crate::util::command(&c.to_string_lossy()).arg("--ping").arg("1").output().map(|o| o.status.success()).unwrap_or(false)
        });
        let (tool, is_daemon) = match (clamd, find_tool("clamscan")) {
            (Some(d), _) => (d, true),
            (None, Some(s)) => (s, false),
            (None, None) => return (String::new(), vec![], String::new()),
        };
        let list = std::env::temp_dir().join(format!("kripta-scan-{}.txt", uuid::Uuid::new_v4().simple()));
        let text: String = files.iter().map(|f| format!("{}\n", f.display())).collect();
        if let Err(e) = std::fs::write(&list, text) {
            return (engine_name(), vec![], e.to_string());
        }
        let mut cmd = crate::util::command(&tool.to_string_lossy());
        cmd.args(["--no-summary", "--infected", "--stdout"]).arg(format!("--file-list={}", list.display()));
        if is_daemon {
            cmd.arg("--fdpass");
        }
        let o = cmd.output();
        let _ = std::fs::remove_file(&list);
        let name = engine_name();
        let o = match o {
            Ok(o) => o,
            Err(e) => return (name, vec![], e.to_string()),
        };
        let out = String::from_utf8_lossy(&o.stdout);
        let threats: Vec<Finding> = out
            .lines()
            .filter_map(|l| l.strip_suffix(" FOUND"))
            .filter_map(|l| l.rsplit_once(": "))
            .map(|(p, sig)| Finding { path: p.to_string(), reason: sig.to_string() })
            .collect();
        let err = match o.status.code() {
            Some(0) | Some(1) => String::new(),
            _ => {
                let e = String::from_utf8_lossy(&o.stderr);
                if e.contains("database") || e.contains("cvd") {
                    "⟦scan.e_no_db⟧".to_string()
                } else {
                    e.lines().last().unwrap_or("errore del motore").to_string()
                }
            }
        };
        (name, threats, err)
    }
}

/// Controllo rapido completo di un'unità montata.
pub fn scan(root: &Path, use_engine: bool) -> Report {
    let start = Instant::now();
    let (risky, warnings, seen, truncated) = collect(root);
    let (engine, threats, engine_error) = if use_engine { run_engine(&risky, root) } else { (String::new(), vec![], String::new()) };
    Report {
        root: root.display().to_string(),
        engine,
        engine_error,
        entries_seen: seen,
        files_checked: risky.len(),
        threats,
        warnings,
        truncated,
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

/// Espelle (smonta) un'unità rimovibile dal punto di montaggio, come utente.
pub fn eject(mount_point: &str) -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    let o = crate::util::command("/usr/sbin/diskutil").args(["eject", mount_point]).output()?;
    #[cfg(target_os = "linux")]
    let o = {
        let dev = crate::util::command("findmnt").args(["-n", "-o", "SOURCE", "--target", mount_point]).output()?;
        let dev = String::from_utf8_lossy(&dev.stdout).trim().to_string();
        crate::util::command("udisksctl").args(["unmount", "-b", &dev]).output()?
    };
    #[cfg(windows)]
    let o = {
        let letter = mount_point.trim_end_matches(['\\', '/']).to_string();
        let script = format!("(New-Object -ComObject Shell.Application).Namespace(17).ParseName('{}').InvokeVerb('Eject')", letter.replace('\'', ""));
        crate::util::command("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", &script]).output()?
    };
    if !o.status.success() {
        anyhow::bail!("{}", String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// File di test standard EICAR (innocuo, riconosciuto da tutti gli antivirus), costruito a pezzi
    /// per non far scattare l'antivirus sul sorgente.
    pub fn eicar() -> String {
        ["X5O!P%@AP[4\\PZX54(P^)7CC)7}", "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!", "$H+H*"].concat()
    }

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("kripta-scan-t-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn heuristics() {
        let d = tmp();
        std::fs::write(d.join("autorun.inf"), "[autorun]\nopen=x.exe\n").unwrap();
        std::fs::write(d.join("Fattura.pdf.exe"), "MZ....").unwrap();
        std::fs::write(d.join("Fattura\u{202E}fdp.exe"), "MZ").unwrap();
        std::fs::create_dir_all(d.join(".Documenti")).unwrap();
        std::fs::write(d.join("Documenti.lnk"), "L").unwrap();
        std::fs::create_dir_all(d.join("foto/2026")).unwrap();
        std::fs::write(d.join("foto/2026/mare.jpg"), "JPEG").unwrap();
        std::fs::write(d.join("foto/rinominato.dat"), b"MZ\x90\x00").unwrap();
        std::fs::write(d.join("note.txt"), "ciao").unwrap();
        let r = scan(&d, false);
        let reasons: Vec<&str> = r.warnings.iter().map(|w| w.reason.as_str()).collect();
        assert!(reasons.contains(&"⟦scan.w_autorun⟧"));
        assert!(reasons.contains(&"⟦scan.w_double_ext⟧"));
        assert!(reasons.contains(&"⟦scan.w_rtlo⟧"));
        assert!(reasons.contains(&"⟦scan.w_lnk_worm⟧"));
        // File a rischio: .inf, .exe (×2), .lnk, eseguibile rinominato; non la foto né il testo.
        assert_eq!(r.files_checked, 5, "{:?}", collect(&d).0);
        assert!(r.threats.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn clean_drive_is_quiet() {
        let d = tmp();
        std::fs::create_dir_all(d.join("Lavoro")).unwrap();
        std::fs::write(d.join("Lavoro/relazione.docx"), "PK").unwrap();
        std::fs::write(d.join("Lavoro/foto.png"), "PNG").unwrap();
        let r = scan(&d, false);
        assert!(r.warnings.is_empty() && r.files_checked == 0 && !r.truncated);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Con un motore ClamAV disponibile (o `KRIPTA_CLAMSCAN` che punta a un comando compatibile)
    /// il file EICAR deve essere rilevato come minaccia.
    #[test]
    fn engine_detects_eicar() {
        if engine_name().is_empty() {
            return;
        }
        let d = tmp();
        std::fs::write(d.join("prova.com"), eicar()).unwrap();
        std::fs::write(d.join("pulito.exe"), "MZ innocuo").unwrap();
        let r = scan(&d, true);
        assert!(r.engine_error.is_empty(), "{}", r.engine_error);
        assert_eq!(r.threats.len(), 1, "{:?}", r.threats);
        assert!(r.threats[0].path.ends_with("prova.com"));
        std::fs::remove_dir_all(&d).unwrap();
    }
}

//! Creazione guidata di partizioni su chiavette e dischi esterni.
//!
//! Il disco viene sempre cancellato e ripartizionato da zero con gli strumenti
//! nativi del sistema operativo:
//! * Windows: `diskpart`
//! * macOS:   `diskutil partitionDisk`
//! * Linux:   `wipefs` + `sfdisk` + `mkfs.*`
//!
//! La generazione dei comandi è separata dall'esecuzione (funzioni pure), così
//! può essere verificata con i test su qualunque sistema.

use crate::devices::{self, Disk, Target};
use crate::protocol::Event;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const MIB: u64 = 1024 * 1024;
pub const GIB: u64 = 1024 * MIB;
/// Dimensione minima di una partizione.
pub const MIN_PART: u64 = 64 * MIB;
/// Spazio riservato a tabella delle partizioni, allineamento ed eventuali
/// partizioni di servizio create dal sistema (EFI su macOS, MSR su Windows).
pub const OVERHEAD: u64 = 300 * MIB;
pub const MAX_PARTS_GPT: usize = 8;
pub const MAX_PARTS_MBR: usize = 4;

/// Una partizione richiesta dall'utente. `size` è in byte; l'ultima partizione
/// occupa sempre lo spazio rimanente e la sua dimensione viene ignorata.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
pub struct PartSpec {
    pub label: String,
    pub size: u64,
    /// exfat | fat32 | ntfs | apfs | hfs | ext4
    pub filesystem: String,
    /// La partizione verrà cifrata con Kripta subito dopo (formattata exFAT nel frattempo).
    #[serde(default)]
    pub encrypt: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FsOption {
    pub id: &'static str,
    pub name: &'static str,
    pub note: &'static str,
    /// Dimensione massima della partizione con questo file system (0 = nessun limite pratico).
    pub max_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Options {
    pub filesystems: Vec<FsOption>,
    pub max_parts_gpt: usize,
    pub max_parts_mbr: usize,
    pub min_part: u64,
    pub overhead: u64,
}

const EXFAT: FsOption = FsOption {
    id: "exfat",
    name: "exFAT",
    note: "fs.note.exfat",
    max_bytes: 0,
};
const FAT32: FsOption = FsOption {
    id: "fat32",
    name: "FAT32",
    note: "fs.note.fat32",
    #[cfg(windows)]
    max_bytes: 32 * GIB,
    #[cfg(not(windows))]
    max_bytes: 2048 * GIB,
};

/// File system disponibili su questo computer.
pub fn options() -> Options {
    #[allow(unused_mut)]
    let mut fs = vec![];
    #[cfg(windows)]
    {
        fs.push(EXFAT);
        fs.push(FAT32);
        fs.push(FsOption { id: "ntfs", name: "NTFS", note: "fs.note.ntfs_win", max_bytes: 0 });
    }
    #[cfg(target_os = "macos")]
    {
        fs.push(EXFAT);
        fs.push(FAT32);
        fs.push(FsOption { id: "apfs", name: "APFS", note: "fs.note.apfs", max_bytes: 0 });
        fs.push(FsOption { id: "hfs", name: "Mac OS esteso (journaled)", note: "fs.note.hfs", max_bytes: 0 });
    }
    #[cfg(target_os = "linux")]
    {
        if has_tool("mkfs.exfat") {
            fs.push(EXFAT);
        }
        if has_tool("mkfs.vfat") || has_tool("mkfs.fat") {
            fs.push(FAT32);
        }
        if has_tool("mkfs.ext4") {
            fs.push(FsOption { id: "ext4", name: "ext4", note: "fs.note.ext4", max_bytes: 0 });
        }
        if has_tool("mkfs.ntfs") {
            fs.push(FsOption { id: "ntfs", name: "NTFS", note: "fs.note.ntfs_linux", max_bytes: 0 });
        }
    }
    Options { filesystems: fs, max_parts_gpt: MAX_PARTS_GPT, max_parts_mbr: MAX_PARTS_MBR, min_part: MIN_PART, overhead: OVERHEAD }
}

#[cfg(target_os = "linux")]
fn has_tool(name: &str) -> bool {
    let path = std::env::var("PATH").unwrap_or_default();
    let found = path
        .split(':')
        .chain(["/usr/sbin", "/sbin", "/usr/bin", "/bin"])
        .any(|d| std::path::Path::new(d).join(name).is_file());
    found
}

/// Etichetta sicura per tutti i file system e gli strumenti: A-Z 0-9 _ -, max 11 caratteri.
pub fn sanitize_label(label: &str, fallback: &str) -> String {
    let s: String = label
        .chars()
        .map(|c| if c == ' ' { '_' } else { c.to_ascii_uppercase() })
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(11)
        .collect();
    if s.is_empty() {
        fallback.to_string()
    } else {
        s
    }
}

/// Una partizione pronta per l'esecuzione: dimensione definitiva (None = resto del disco).
#[derive(Debug, Clone, PartialEq)]
pub struct Planned {
    pub label: String,
    pub size: Option<u64>,
    pub filesystem: String,
}

/// Verifica la richiesta e calcola il piano definitivo.
pub fn plan(disk_size: u64, scheme: &str, parts: &[PartSpec], allowed: &[FsOption]) -> Result<Vec<Planned>> {
    let max = match scheme {
        "gpt" => MAX_PARTS_GPT,
        "mbr" => MAX_PARTS_MBR,
        _ => bail!(m!("err.part_scheme")),
    };
    if parts.is_empty() {
        bail!(m!("err.part_none"));
    }
    if parts.len() > max {
        bail!(m!("err.part_max", scheme.to_uppercase(), max));
    }
    if scheme == "mbr" && disk_size > 2048 * GIB {
        bail!(m!("err.part_mbr_2tb"));
    }
    let usable = disk_size.saturating_sub(OVERHEAD);
    let mut used = 0u64;
    let mut out = vec![];
    let n = parts.len();
    for (i, p) in parts.iter().enumerate() {
        let fs_id = if p.encrypt { "exfat" } else { p.filesystem.as_str() };
        let fs = allowed
            .iter()
            .find(|f| f.id == fs_id)
            .with_context(|| m!("err.part_fs_unavailable", fs_id))?;
        let last = i + 1 == n;
        let size = if last {
            usable.saturating_sub(used)
        } else {
            // Allineamento a 1 MiB.
            p.size / MIB * MIB
        };
        if size < MIN_PART {
            if last {
                bail!(m!("err.part_too_small_last", i + 1, MIN_PART / MIB));
            }
            bail!(m!("err.part_too_small", i + 1, MIN_PART / MIB));
        }
        if fs.max_bytes > 0 && size > fs.max_bytes {
            bail!(m!("err.part_too_big", i + 1, fs.name, fs.max_bytes / GIB));
        }
        used += size;
        let fallback = if p.encrypt { "KRIPTA" } else { "DATI" };
        out.push(Planned {
            label: sanitize_label(&p.label, fallback),
            size: if last { None } else { Some(size) },
            filesystem: fs_id.to_string(),
        });
    }
    if used > usable {
        bail!(m!("err.part_over_capacity"));
    }
    Ok(out)
}

/// Argomenti di `diskutil partitionDisk`.
// Usata solo sul sistema corrispondente (e nei test).
#[allow(dead_code)]
pub fn diskutil_args(disk: &str, scheme: &str, plan: &[Planned]) -> Vec<String> {
    let mut a = vec![
        "partitionDisk".to_string(),
        disk.to_string(),
        plan.len().to_string(),
        if scheme == "mbr" { "MBR" } else { "GPT" }.to_string(),
    ];
    for p in plan {
        let fs = match p.filesystem.as_str() {
            "fat32" => "MS-DOS FAT32",
            "apfs" => "APFS",
            "hfs" => "JHFS+",
            _ => "ExFAT",
        };
        a.push(fs.into());
        a.push(p.label.clone());
        a.push(match p.size {
            Some(s) => format!("{}S", s / 512),
            None => "R".into(),
        });
    }
    a
}

/// Script per `sfdisk`.
// Usata solo sul sistema corrispondente (e nei test).
#[allow(dead_code)]
pub fn sfdisk_script(scheme: &str, plan: &[Planned]) -> String {
    let mut s = format!("label: {}\n", if scheme == "mbr" { "dos" } else { "gpt" });
    for p in plan {
        let ty = match (scheme, p.filesystem.as_str()) {
            ("mbr", "fat32") => "c",
            ("mbr", "ext4") => "83",
            ("mbr", _) => "7",
            (_, "ext4") => "0FC63DAF-8483-4772-8E79-3D69D8477DE4",
            _ => "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
        };
        let size = p.size.map(|b| format!("size={}MiB, ", b / MIB)).unwrap_or_default();
        let name = if scheme == "gpt" { format!(", name=\"{}\"", p.label) } else { String::new() };
        s.push_str(&format!("{size}type={ty}{name}\n"));
    }
    s
}

/// Comando di formattazione Linux per una partizione.
// Usata solo sul sistema corrispondente (e nei test).
#[allow(dead_code)]
pub fn mkfs_command(p: &Planned, dev: &str) -> (String, Vec<String>) {
    let l = p.label.clone();
    let d = dev.to_string();
    match p.filesystem.as_str() {
        "fat32" => ("mkfs.vfat".into(), vec!["-F".into(), "32".into(), "-n".into(), l, d]),
        "ext4" => ("mkfs.ext4".into(), vec!["-F".into(), "-L".into(), l, d]),
        "ntfs" => ("mkfs.ntfs".into(), vec!["-Q".into(), "-F".into(), "-L".into(), l, d]),
        _ => ("mkfs.exfat".into(), vec!["-L".into(), l, d]),
    }
}

/// Script per `diskpart`.
// Usata solo sul sistema corrispondente (e nei test).
#[allow(dead_code)]
pub fn diskpart_script(disk_number: u32, scheme: &str, plan: &[Planned]) -> String {
    let mut s = format!(
        "select disk {disk_number}\r\nattributes disk clear readonly noerr\r\nonline disk noerr\r\nclean\r\nconvert {}\r\n",
        if scheme == "mbr" { "mbr" } else { "gpt" }
    );
    for p in plan {
        match p.size {
            Some(b) => s.push_str(&format!("create partition primary size={}\r\n", b / MIB)),
            None => s.push_str("create partition primary\r\n"),
        }
        let fs = match p.filesystem.as_str() {
            "fat32" => "fat32",
            "ntfs" => "ntfs",
            _ => "exfat",
        };
        s.push_str(&format!("format fs={fs} quick label=\"{}\"\r\nassign\r\n", p.label));
    }
    s
}

fn progress(emit: &dyn Fn(Event), phase: &str, pct: f64, detail: impl Into<String>) {
    emit(Event::Progress { phase: phase.into(), pct, detail: detail.into() });
}

fn find_disk(path: &str) -> Result<Disk> {
    devices::list()?
        .into_iter()
        .find(|d| d.path == path)
        .with_context(|| m!("err.device_not_found", path))
}

fn out_ok(cmd: &str, out: std::process::Output) -> Result<String> {
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let msg = if err.trim().is_empty() { stdout.trim().to_string() } else { err.trim().to_string() };
        let tail: Vec<&str> = msg.lines().rev().take(4).collect();
        bail!(m!("err.tool_failed", cmd, tail.into_iter().rev().collect::<Vec<_>>().join(" ")));
    }
    Ok(stdout)
}

/// Esegue il partizionamento (processo privilegiato). Restituisce le nuove partizioni.
pub fn execute(disk_path: &str, expected_size: u64, scheme: &str, parts: &[PartSpec], emit: &dyn Fn(Event)) -> Result<Vec<Target>> {
    progress(emit, "prepare", 2.0, m!("prog.disk_check"));
    // Il processo privilegiato non si fida dei dati dell'interfaccia: il disco
    // deve comparire nell'elenco dei dischi consentiti (mai quelli di sistema)
    // e avere la stessa capacità mostrata all'utente.
    let disk = find_disk(disk_path)?;
    if disk.size != expected_size {
        bail!(m!("err.disk_mismatch"));
    }
    let plan = plan(disk.size, scheme, parts, &options().filesystems)?;

    #[cfg(target_os = "macos")]
    {
        progress(emit, "partition", 15.0, m!("prog.part_and_format"));
        let args = diskutil_args(&disk.path, scheme, &plan);
        let out = crate::util::command("/usr/sbin/diskutil").args(&args).output()?;
        out_ok("diskutil", out)?;
    }

    #[cfg(target_os = "linux")]
    {
        use std::io::Write;
        progress(emit, "prepare", 5.0, m!("prog.unmount"));
        for t in &disk.targets {
            for m in &t.mount_points {
                let out = crate::util::command("umount").arg(m).output()?;
                if !out.status.success() {
                    bail!(m!("err.dismount_busy_at", m));
                }
            }
        }
        progress(emit, "partition", 12.0, m!("prog.wipe_table"));
        out_ok("wipefs", crate::util::command("wipefs").args(["-a", &disk.path]).output()?)?;
        progress(emit, "partition", 20.0, m!("prog.part_create"));
        let mut child = crate::util::command("sfdisk")
            .args(["--wipe", "always", "--wipe-partitions", "always", &disk.path])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .context(m!("err.tool_missing", "sfdisk"))?;
        child.stdin.take().unwrap().write_all(sfdisk_script(scheme, &plan).as_bytes())?;
        out_ok("sfdisk", child.wait_with_output()?)?;
        let _ = crate::util::command("udevadm").arg("settle").output();
        let devs = linux_partitions(&disk.path, plan.len())?;
        for (i, (p, dev)) in plan.iter().zip(&devs).enumerate() {
            progress(
                emit,
                "format",
                30.0 + 65.0 * i as f64 / plan.len() as f64,
                m!("prog.formatting", p.label, dev),
            );
            let (cmd, args) = mkfs_command(p, dev);
            out_ok(&cmd, crate::util::command(&cmd).args(&args).output()?)?;
        }
        let _ = crate::util::command("udevadm").arg("settle").output();
    }

    #[cfg(windows)]
    {
        let n: u32 = disk
            .path
            .trim_start_matches("\\\\.\\PhysicalDrive")
            .parse()
            .context("numero di disco non valido")?;
        progress(emit, "partition", 15.0, m!("prog.part_and_format"));
        let script = std::env::temp_dir().join(format!("kripta-diskpart-{}.txt", uuid::Uuid::new_v4().simple()));
        std::fs::write(&script, diskpart_script(n, scheme, &plan))?;
        let out = crate::util::command("diskpart.exe").arg("/s").arg(&script).output();
        let _ = std::fs::remove_file(&script);
        out_ok("diskpart", out?)?;
    }

    progress(emit, "finish", 97.0, m!("prog.verify_result"));
    // Il sistema impiega qualche istante a rilevare le nuove partizioni.
    let mut targets = vec![];
    for _ in 0..20 {
        if let Ok(d) = find_disk(&disk.path) {
            targets = d.targets;
            if targets.len() >= plan.len() {
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    progress(emit, "finish", 100.0, "Completato.");
    Ok(targets)
}

#[cfg(target_os = "linux")]
fn linux_partitions(disk: &str, expected: usize) -> Result<Vec<String>> {
    #[derive(Deserialize)]
    struct L {
        blockdevices: Vec<D>,
    }
    #[derive(Deserialize)]
    struct D {
        path: String,
        #[serde(rename = "type")]
        kind: String,
        #[serde(default)]
        children: Vec<D>,
    }
    for _ in 0..20 {
        let json = devices::run("lsblk", &["-J", "-o", "PATH,TYPE", disk])?;
        let l: L = serde_json::from_str(&json)?;
        let parts: Vec<String> = l
            .blockdevices
            .into_iter()
            .flat_map(|d| d.children)
            .filter(|c| c.kind == "part")
            .map(|c| c.path)
            .collect();
        if parts.len() >= expected {
            return Ok(parts);
        }
        let _ = crate::util::command("partx").args(["-u", disk]).output();
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    bail!(m!("err.parts_not_detected"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fs() -> Vec<FsOption> {
        vec![
            EXFAT,
            FsOption { id: "fat32", name: "FAT32", note: "", max_bytes: 32 * GIB },
            FsOption { id: "ext4", name: "ext4", note: "", max_bytes: 0 },
        ]
    }
    fn p(label: &str, size: u64, fs: &str, encrypt: bool) -> PartSpec {
        PartSpec { label: label.into(), size, filesystem: fs.into(), encrypt }
    }

    #[test]
    fn plan_last_takes_rest_and_aligns() {
        let disk = 64 * GIB;
        let r = plan(disk, "gpt", &[p("privato", 40 * GIB + 123, "ntfs", true), p("Condiviso ok", 1, "exfat", false)], &fs()).unwrap();
        assert_eq!(r[0], Planned { label: "PRIVATO".into(), size: Some(40 * GIB), filesystem: "exfat".into() });
        assert_eq!(r[1].label, "CONDIVISO_O");
        assert_eq!(r[1].size, None);
    }

    #[test]
    fn plan_rejects_bad_requests() {
        let disk = 16 * GIB;
        assert!(plan(disk, "gpt", &[], &fs()).is_err());
        assert!(plan(disk, "xyz", &[p("A", 0, "exfat", false)], &fs()).is_err());
        // Ultima partizione senza spazio.
        assert!(plan(disk, "gpt", &[p("A", 16 * GIB, "exfat", false), p("B", 0, "exfat", false)], &fs()).is_err());
        // Troppo piccola.
        assert!(plan(disk, "gpt", &[p("A", 10 * MIB, "exfat", false), p("B", 0, "exfat", false)], &fs()).is_err());
        // Troppe partizioni MBR.
        let five: Vec<_> = (0..5).map(|_| p("A", GIB, "exfat", false)).collect();
        assert!(plan(disk, "mbr", &five, &fs()).is_err());
        assert!(plan(disk, "gpt", &five, &fs()).is_ok());
        // File system non disponibile.
        assert!(plan(disk, "gpt", &[p("A", 0, "apfs", false)], &fs()).is_err());
        // Limite FAT32.
        assert!(plan(64 * GIB, "gpt", &[p("A", 0, "fat32", false)], &fs()).is_err());
    }

    #[test]
    fn labels() {
        assert_eq!(sanitize_label("Lavoro 2026!", "X"), "LAVORO_2026");
        assert_eq!(sanitize_label("àèì", "DATI"), "DATI");
    }

    fn sample() -> Vec<Planned> {
        vec![
            Planned { label: "PRIVATO".into(), size: Some(10 * GIB), filesystem: "exfat".into() },
            Planned { label: "SCAMBIO".into(), size: None, filesystem: "fat32".into() },
        ]
    }

    #[test]
    fn diskutil() {
        let a = diskutil_args("/dev/disk4", "gpt", &sample());
        assert_eq!(
            a,
            ["partitionDisk", "/dev/disk4", "2", "GPT", "ExFAT", "PRIVATO", "20971520S", "MS-DOS FAT32", "SCAMBIO", "R"]
        );
    }

    #[test]
    fn sfdisk() {
        assert_eq!(
            sfdisk_script("gpt", &sample()),
            "label: gpt\nsize=10240MiB, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name=\"PRIVATO\"\ntype=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name=\"SCAMBIO\"\n"
        );
        assert_eq!(sfdisk_script("mbr", &sample()), "label: dos\nsize=10240MiB, type=7\ntype=c\n");
        let (cmd, args) = mkfs_command(&sample()[1], "/dev/sdb2");
        assert_eq!(cmd, "mkfs.vfat");
        assert_eq!(args, ["-F", "32", "-n", "SCAMBIO", "/dev/sdb2"]);
    }

    #[test]
    fn diskpart() {
        let s = diskpart_script(2, "gpt", &sample());
        assert!(s.starts_with("select disk 2\r\n"));
        assert!(s.contains("clean\r\nconvert gpt\r\ncreate partition primary size=10240\r\nformat fs=exfat quick label=\"PRIVATO\"\r\nassign\r\n"));
        assert!(s.ends_with("create partition primary\r\nformat fs=fat32 quick label=\"SCAMBIO\"\r\nassign\r\n"));
    }
}

//! Kit di apertura: piccola partizione in chiaro (FAT32, «KRIPTA») accanto all'area cifrata, con
//! Kripta portabile per Windows e Mac e un LEGGIMI. Su un computer senza Kripta l'utente apre la
//! partizione, avvia Kripta, inserisce la password e l'area cifrata si apre (servono i diritti di
//! amministratore per il driver di VeraCrypt, installato dal kit se manca).
//!
//! Il kit è un archivio zip pubblicato sul sito e elencato nell'elenco firmato degli aggiornamenti
//! (`open-kit`): si scarica solo con firma, dimensione e SHA-256 validi, prima di toccare il disco.

use anyhow::{bail, Context, Result};
use kripta_escrow::update as up;
use std::path::{Path, PathBuf};

pub const KIT_KIND: &str = kripta_core::update::kind::OPEN_KIT;
/// Dimensione della partizione del kit.
pub const KIT_SIZE: u64 = 320 * 1024 * 1024;
/// Capacità minima del disco per aggiungere il kit (resta almeno ~600 MB cifrati).
pub const MIN_DISK: u64 = 900 * 1000 * 1000;
/// File che identifica la radice di un kit (scritto nella partizione).
pub const MARKER: &str = ".kripta-kit";
pub const KIT_LABEL: &str = "KRIPTA";
pub const DATA_LABEL: &str = "KRIPTA-DATI";

/// Il kit si può aggiungere? Uso personale sempre; aziendale solo se lo consente il criterio
/// firmato del server e le unità non hanno lo sblocco automatico (password sconosciuta all'utente).
pub fn allowed() -> bool {
    let Some(role) = crate::role::load() else { return false };
    if role.is_personal() {
        return true;
    }
    if !role.is_enterprise() {
        return false;
    }
    let e = crate::config::effective_policy();
    e.policy.open_kit && !e.policy.auto_unlock
}

/// Il disco può ricevere il kit? Rimovibile, con la sola partizione scelta e abbastanza capiente.
pub fn eligible(disk: &crate::devices::Disk, target_path: &str) -> bool {
    disk.removable
        && disk.size >= MIN_DISK
        && (disk.targets.is_empty() || (disk.targets.len() == 1 && disk.targets[0].path == target_path) || disk.path == target_path)
}

fn cache_dir() -> PathBuf {
    crate::appupdate::dir().with_file_name("kit")
}

/// Scarica (o riusa, se identico) l'archivio del kit indicato dall'elenco firmato.
pub fn fetch(progress: &dyn Fn(f64)) -> Result<PathBuf> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let m = up::fetch_manifest().await.map_err(|e| anyhow::anyhow!(m!("err.kit_download", up::plain(&format!("{e:#}")))))?;
        let pkg = m.packages.get(KIT_KIND).context(m!("err.kit_unavailable"))?;
        let dir = cache_dir();
        up::prepare_dir(&dir)?;
        let cached = dir.join(&pkg.file);
        if cached.is_file() && up::sha256_file(&cached).ok().as_deref() == Some(pkg.sha256.to_lowercase().as_str()) {
            return Ok(cached);
        }
        up::download(pkg, &dir, &|got, total| {
            if total > 0 {
                progress(got as f64 / total as f64);
            }
        })
        .await
        .map_err(|e| anyhow::anyhow!(m!("err.kit_download", up::plain(&format!("{e:#}")))))
    })
}

/// Estrae l'archivio nella radice della partizione del kit.
pub fn extract(zip_path: &Path, root: &Path) -> Result<()> {
    let mut z = zip::ZipArchive::new(std::fs::File::open(zip_path)?).context(m!("err.kit_archive"))?;
    for i in 0..z.len() {
        let mut e = z.by_index(i).context(m!("err.kit_archive"))?;
        // Solo percorsi relativi dentro la radice (niente "..", percorsi assoluti o collegamenti).
        let Some(rel) = e.enclosed_name() else { bail!(m!("err.kit_archive")) };
        if e.is_symlink() {
            bail!(m!("err.kit_archive"));
        }
        let out = root.join(rel);
        if e.is_dir() {
            std::fs::create_dir_all(&out)?;
            continue;
        }
        if let Some(p) = out.parent() {
            std::fs::create_dir_all(p)?;
        }
        let mut f = std::fs::File::create(&out).with_context(|| m!("err.kit_write", out.display()))?;
        std::io::copy(&mut e, &mut f).with_context(|| m!("err.kit_write", out.display()))?;
        f.sync_all().ok();
    }
    let marker = serde_json::json!({ "format": "kripta-kit/1", "written_by": env!("CARGO_PKG_VERSION") });
    std::fs::write(root.join(MARKER), serde_json::to_vec_pretty(&marker)?)?;
    Ok(())
}

/// Monta la partizione del kit, vi estrae l'archivio e (su Linux) la smonta.
pub fn populate(kit_path: &str, zip_path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let _ = crate::util::command("/usr/sbin/diskutil").args(["mount", kit_path]).output();
        let mut root = None;
        for _ in 0..20 {
            if let Some(m) = crate::devices::find_target(kit_path).ok().and_then(|t| t.mount_points.into_iter().next()) {
                root = Some(m);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        let root = root.context(m!("err.kit_mount"))?;
        extract(zip_path, Path::new(&root))
    }
    #[cfg(windows)]
    {
        let mut root = None;
        for _ in 0..30 {
            if let Some(m) = crate::devices::find_target(kit_path).ok().and_then(|t| t.mount_points.into_iter().next()) {
                root = Some(m);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        let root = root.context(m!("err.kit_mount"))?;
        let _w = crate::protect::allow_kripta_writes();
        extract(zip_path, Path::new(&root))
    }
    #[cfg(target_os = "linux")]
    {
        let dir = std::env::temp_dir().join(format!("kripta-kit-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir)?;
        let out = crate::util::command("mount").args(["-t", "vfat", kit_path]).arg(&dir).output()?;
        if !out.status.success() {
            let _ = std::fs::remove_dir(&dir);
            bail!(m!("err.kit_mount"));
        }
        let r = extract(zip_path, &dir);
        let _ = crate::util::command("sync").output();
        let _ = crate::util::command("umount").arg(&dir).output();
        let _ = std::fs::remove_dir(&dir);
        r
    }
}

/// Kripta è stato avviato dal kit di apertura di una chiavetta (calcolato una volta).
pub fn kit_mode() -> bool {
    static MODE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *MODE.get_or_init(|| running_from().is_some())
}

/// Radice del kit da cui è stato avviato Kripta, se è avviato da una chiavetta con il kit.
pub fn running_from() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    #[cfg(target_os = "macos")]
    let root = exe.ancestors().nth(4)?.to_path_buf(); // <radice>/Kripta.app/Contents/MacOS/kripta
    #[cfg(windows)]
    let root = exe.parent()?.to_path_buf();
    #[cfg(target_os = "linux")]
    let root = {
        let _ = &exe;
        PathBuf::from(std::env::var_os("APPIMAGE")?).parent()?.to_path_buf()
    };
    root.join(MARKER).is_file().then_some(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn make_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let mut w = zip::ZipWriter::new(std::fs::File::create(path).unwrap());
        for (name, data) in entries {
            w.start_file(*name, zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored)).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap();
    }

    #[test]
    fn extract_writes_files_and_marker() {
        let d = std::env::temp_dir().join(format!("kripta-kit-test-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(d.join("root")).unwrap();
        make_zip(&d.join("k.zip"), &[("LEGGIMI.html", b"ciao"), ("veracrypt/manifest.json", b"{}")]);
        extract(&d.join("k.zip"), &d.join("root")).unwrap();
        assert_eq!(std::fs::read(d.join("root/LEGGIMI.html")).unwrap(), b"ciao");
        assert!(d.join("root/veracrypt/manifest.json").is_file());
        assert!(d.join("root").join(MARKER).is_file());
        // Percorsi che escono dalla radice: rifiutati.
        make_zip(&d.join("bad.zip"), &[("../fuori.txt", b"x")]);
        assert!(extract(&d.join("bad.zip"), &d.join("root")).is_err());
        assert!(!d.join("fuori.txt").exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}

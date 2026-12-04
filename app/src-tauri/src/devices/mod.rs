//! Enumerazione dei dispositivi di archiviazione cifrabili.
//!
//! I dischi di sistema/avvio e le partizioni di servizio (EFI, ripristino, ...)
//! non vengono mai elencati, così non possono essere selezionati per errore.

use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Disk {
    /// Percorso del disco intero (/dev/sdb, /dev/disk4, \\.\PhysicalDrive1).
    pub path: String,
    pub model: String,
    pub serial: String,
    pub size: u64,
    pub removable: bool,
    pub bus: String,
    pub targets: Vec<Target>,
}

/// Un'unità selezionabile: una partizione o un disco senza tabella delle partizioni.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    /// Percorso del dispositivo a blocchi; su Windows è il percorso stile
    /// VeraCrypt `\Device\HarddiskN\PartitionM`.
    pub path: String,
    /// Percorso del disco che contiene la partizione.
    pub disk_path: String,
    pub size: u64,
    pub sector_size: u32,
    /// Etichetta del file system attuale (se presente).
    pub label: String,
    /// Tipo di file system rilevato dal sistema operativo ("" se nessuno/sconosciuto).
    pub filesystem: String,
    pub mount_points: Vec<String>,
    pub removable: bool,
    pub model: String,
    pub serial: String,
    /// Nessun file system riconosciuto e non montata: potenziale unità Kripta.
    pub maybe_kripta: bool,
    #[serde(default)]
    pub disk_number: Option<u32>,
    #[serde(default)]
    pub partition_number: Option<u32>,
    /// macOS: disco di backup Time Machine (mai cifrabile con Kripta; i controlli USB lo ignorano
    /// secondo il criterio `time_machine`).
    #[serde(default)]
    pub time_machine: bool,
    /// Il file system è cifrato dal sistema operativo (APFS cifrato).
    #[serde(default)]
    pub fs_encrypted: bool,
}

impl Target {
    /// Va escluso dai controlli USB (antivirus all'inserimento, sola lettura)? Solo dischi Time Machine.
    pub fn usb_ignored(&self, p: &kripta_core::policy::Policy) -> bool {
        self.time_machine && p.time_machine.ignores(self.fs_encrypted)
    }

    /// Etichetta leggibile per l'interfaccia e per i metadati di escrow.
    pub fn display_name(&self) -> String {
        let mut s = if self.label.is_empty() { self.model.clone() } else { format!("{} ({})", self.label, self.model) };
        if s.trim().is_empty() {
            s = self.path.clone();
        }
        s
    }
}

pub fn list() -> anyhow::Result<Vec<Disk>> {
    #[cfg(target_os = "linux")]
    return linux::list();
    #[cfg(target_os = "macos")]
    return macos::list();
    #[cfg(windows)]
    return windows::list();
    #[allow(unreachable_code)]
    Ok(vec![])
}

/// Cerca un target per percorso in un'enumerazione aggiornata (il processo
/// privilegiato non si fida dei dati ricevuti dall'interfaccia).
pub fn find_target(path: &str) -> anyhow::Result<Target> {
    for d in list()? {
        for t in d.targets {
            if t.path == path {
                return Ok(t);
            }
        }
    }
    anyhow::bail!(crate::m!("err.device_not_found", path))
}

pub(crate) fn run(cmd: &str, args: &[&str]) -> anyhow::Result<String> {
    let out = crate::util::command(cmd).args(args).output()?;
    if !out.status.success() {
        anyhow::bail!("{cmd} {:?}: {}", args, String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

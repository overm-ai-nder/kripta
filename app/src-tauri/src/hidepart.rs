//! Tipo della partizione dei volumi Kripta: marcata con un tipo che Windows, macOS e Linux non
//! montano da soli, così un computer senza Kripta non propone di formattarla
//! (vedi `kripta_core::ptable`). Si applica dopo la cifratura e, per le unità cifrate con versioni
//! precedenti, alla prima apertura con Kripta 2.3.

use crate::devices::Target;
use anyhow::Result;

#[cfg(unix)]
struct Dev(crate::rawio::RawDevice);

#[cfg(unix)]
impl kripta_core::ptable::DiskIo for Dev {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        let v = self.0.read_region(offset, buf.len()).map_err(std::io::Error::other)?;
        buf.copy_from_slice(&v);
        Ok(())
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> std::io::Result<()> {
        self.0.write_region(offset, data).map_err(std::io::Error::other)
    }
}

/// Primo byte della partizione sul disco (None: il target è il disco intero).
#[cfg(target_os = "macos")]
fn partition_offset(t: &Target) -> Result<Option<u64>> {
    let out = crate::util::command("/usr/sbin/diskutil").args(["info", "-plist", &t.path]).output()?;
    let d = plist::Value::from_reader_xml(&out.stdout[..])?.into_dictionary().unwrap_or_default();
    Ok(d.get("PartitionMapPartitionOffset").and_then(|v| v.as_unsigned_integer()))
}

#[cfg(target_os = "linux")]
fn partition_offset(t: &Target) -> Result<Option<u64>> {
    let name = std::path::Path::new(&t.path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    match std::fs::read_to_string(format!("/sys/class/block/{name}/start")) {
        // /sys esprime sempre l'inizio in unità da 512 byte.
        Ok(s) => Ok(Some(s.trim().parse::<u64>()? * 512)),
        Err(_) => Ok(None),
    }
}

/// Marca la partizione come volume Kripta. `Ok(true)` se il tipo è stato cambiato.
#[cfg(unix)]
pub fn hide(t: &Target) -> Result<bool> {
    if t.path == t.disk_path {
        return Ok(false);
    }
    let Some(offset) = partition_offset(t)? else { return Ok(false) };
    let ss = u64::from(t.sector_size.max(512));
    if offset % ss != 0 {
        return Ok(false);
    }
    let _writes = crate::protect::allow_kripta_writes();
    let mut d = Dev(crate::rawio::RawDevice::open(&t.disk_path, true)?);
    let changed = kripta_core::ptable::set_kripta_type(&mut d, ss, offset / ss).map_err(|e| anyhow::anyhow!("{e}"))?;
    d.0.sync()?;
    if let Some(old) = &changed {
        eprintln!("{}: tipo di partizione {} → volume Kripta", t.path, old.describe());
    }
    Ok(changed.is_some())
}

#[cfg(windows)]
pub fn hide(t: &Target) -> Result<bool> {
    let (Some(disk), Some(part)) = (t.disk_number, t.partition_number) else { return Ok(false) };
    let guid = kripta_core::ptable::KRIPTA_GPT_TYPE;
    let mbr = kripta_core::ptable::KRIPTA_MBR_TYPE;
    let script = format!(
        r#"$ErrorActionPreference = 'Stop'
$d = Get-Disk -Number {disk}
$p = Get-Partition -DiskNumber {disk} -PartitionNumber {part}
if ($d.PartitionStyle -eq 'GPT') {{
  if ($p.GptType -ne '{{{guid}}}') {{ Set-Partition -DiskNumber {disk} -PartitionNumber {part} -GptType '{{{guid}}}'; 'changed' }}
}} elseif ($d.PartitionStyle -eq 'MBR') {{
  if ([int]$p.MbrType -ne {mbr}) {{
    try {{ Set-Partition -DiskNumber {disk} -PartitionNumber {part} -MbrType {mbr} }}
    catch {{ "select disk {disk}`nselect partition {part}`nset id={mbr:02X} override`n" | diskpart.exe | Out-Null; if ($LASTEXITCODE -ne 0) {{ throw 'diskpart' }} }}
    'changed'
  }}
}}"#
    );
    let _writes = crate::protect::allow_kripta_writes();
    let out = crate::util::command("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .output()?;
    if !out.status.success() {
        anyhow::bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let changed = String::from_utf8_lossy(&out.stdout).contains("changed");
    if changed {
        // Windows rienumera la partizione (toglie la lettera all'area illeggibile): breve attesa
        // prima che VeraCrypt la apra.
        std::thread::sleep(std::time::Duration::from_millis(1500));
        eprintln!("{}: partizione marcata come volume Kripta", t.path);
    }
    Ok(changed)
}

/// Come `hide`, ma un errore viene solo registrato: non deve mai impedire apertura o cifratura.
pub fn hide_quietly(t: &Target) {
    if let Err(e) = hide(t) {
        eprintln!("{}: tipo di partizione non cambiato: {e:#}", t.path);
    }
}

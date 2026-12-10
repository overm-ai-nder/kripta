use super::{run, Disk, Target};
use serde::Deserialize;

const SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$out = @(Get-Disk | Where-Object { -not $_.IsBoot -and -not $_.IsSystem -and -not $_.IsOffline } | ForEach-Object {
  $disk = $_
  $parts = @(Get-Partition -DiskNumber $disk.Number | ForEach-Object {
    $v = $_ | Get-Volume
    [pscustomobject]@{
      Number = [int]$_.PartitionNumber; Size = [uint64]$_.Size
      Letter = ([string]$_.DriveLetter).Trim([char]0).Trim()
      Type = [string]$_.Type; GptType = [string]$_.GptType; MbrType = [int]$_.MbrType; IsSystem = [bool]$_.IsSystem; IsBoot = [bool]$_.IsBoot
      FS = [string]$v.FileSystem; Label = [string]$v.FileSystemLabel
    }
  })
  [pscustomobject]@{
    Number = [int]$disk.Number; Model = [string]$disk.FriendlyName; Serial = ([string]$disk.SerialNumber).Trim()
    Size = [uint64]$disk.Size; Bus = [string]$disk.BusType; Sector = [int]$disk.LogicalSectorSize
    Partitions = $parts
  }
})
ConvertTo-Json -InputObject $out -Depth 4 -Compress
"#;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct WDisk {
    number: u32,
    model: Option<String>,
    serial: Option<String>,
    size: u64,
    bus: Option<String>,
    sector: Option<u32>,
    #[serde(default)]
    partitions: Vec<WPart>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct WPart {
    number: u32,
    size: u64,
    letter: Option<String>,
    #[serde(rename = "Type")]
    kind: Option<String>,
    #[serde(default)]
    gpt_type: Option<String>,
    #[serde(default)]
    mbr_type: Option<i64>,
    is_system: bool,
    is_boot: bool,
    #[serde(rename = "FS")]
    fs: Option<String>,
    label: Option<String>,
}

const SERVICE_TYPES: &[&str] = &["System", "Reserved", "Recovery", "Unknown"];

fn is_kripta_type(p: &WPart) -> bool {
    let guid = p.gpt_type.as_deref().unwrap_or("").trim_matches(|c| c == '{' || c == '}');
    guid.eq_ignore_ascii_case(kripta_core::ptable::KRIPTA_GPT_TYPE)
        || p.mbr_type == Some(i64::from(kripta_core::ptable::KRIPTA_MBR_TYPE))
}

pub fn list() -> anyhow::Result<Vec<Disk>> {
    let json = run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", SCRIPT],
    )?;
    let json = json.trim();
    if json.is_empty() {
        return Ok(vec![]);
    }
    let disks: Vec<WDisk> = serde_json::from_str(json)?;
    let mut out = vec![];
    for d in disks {
        let bus = d.bus.unwrap_or_default();
        let removable = matches!(bus.as_str(), "USB" | "SD" | "MMC");
        let model = d.model.unwrap_or_default();
        let serial = d.serial.unwrap_or_default();
        let targets: Vec<Target> = d
            .partitions
            .into_iter()
            .filter(|p| !p.is_system && !p.is_boot && p.size >= 8 * 1024 * 1024)
            // I volumi Kripta hanno un tipo proprio, che Windows riporta come «Unknown».
            .filter(|p| is_kripta_type(p) || !SERVICE_TYPES.contains(&p.kind.as_deref().unwrap_or("")))
            .map(|p| {
                let letter = p.letter.unwrap_or_default();
                let mounts = if letter.is_empty() { vec![] } else { vec![format!("{letter}:\\")] };
                let fs = p.fs.unwrap_or_default();
                let fs = if fs.eq_ignore_ascii_case("RAW") { String::new() } else { fs };
                Target {
                    path: format!("\\Device\\Harddisk{}\\Partition{}", d.number, p.number),
                    disk_path: format!("\\\\.\\PhysicalDrive{}", d.number),
                    size: p.size,
                    sector_size: d.sector.unwrap_or(512),
                    label: p.label.unwrap_or_default(),
                    maybe_kripta: fs.is_empty() && mounts.is_empty(),
                    filesystem: fs,
                    mount_points: mounts,
                    removable,
                    model: model.clone(),
                    serial: serial.clone(),
                    disk_number: Some(d.number),
                    partition_number: Some(p.number),
                    time_machine: false,
                    fs_encrypted: false,
                }
            })
            .collect();
        out.push(Disk {
            path: format!("\\\\.\\PhysicalDrive{}", d.number),
            model,
            serial,
            size: d.size,
            removable,
            bus,
            targets,
        });
    }
    Ok(out)
}

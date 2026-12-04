use super::{run, Disk, Target};
use serde::Deserialize;

#[derive(Deserialize)]
struct Lsblk {
    blockdevices: Vec<Dev>,
}

#[derive(Deserialize)]
struct Dev {
    path: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    rm: Option<serde_json::Value>,
    #[serde(default)]
    hotplug: Option<serde_json::Value>,
    #[serde(default)]
    tran: Option<String>,
    #[serde(default)]
    fstype: Option<String>,
    #[serde(default)]
    mountpoint: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    serial: Option<String>,
    #[serde(rename = "log-sec", default)]
    log_sec: Option<u32>,
    #[serde(default)]
    children: Vec<Dev>,
}

fn truthy(v: &Option<serde_json::Value>) -> bool {
    match v {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::String(s)) => s == "1" || s == "true",
        Some(serde_json::Value::Number(n)) => n.as_u64() == Some(1),
        _ => false,
    }
}

const SYSTEM_MOUNTS: &[&str] = &["/", "/boot", "/boot/efi", "/efi", "/usr", "/var", "/home", "[SWAP]"];

fn is_system(d: &Dev) -> bool {
    d.mountpoint.as_deref().map(|m| SYSTEM_MOUNTS.contains(&m)).unwrap_or(false)
        || d.children.iter().any(is_system)
}

fn collect_mounts(d: &Dev, out: &mut Vec<String>) {
    if let Some(m) = &d.mountpoint {
        out.push(m.clone());
    }
    for c in &d.children {
        collect_mounts(c, out);
    }
}

pub fn list() -> anyhow::Result<Vec<Disk>> {
    let json = run(
        "lsblk",
        &["-J", "-b", "-o", "PATH,SIZE,TYPE,RM,HOTPLUG,TRAN,FSTYPE,MOUNTPOINT,LABEL,MODEL,SERIAL,LOG-SEC"],
    )?;
    let parsed: Lsblk = serde_json::from_str(&json)?;
    let mut disks = vec![];
    for d in parsed.blockdevices {
        if d.kind != "disk" || is_system(&d) {
            continue;
        }
        let removable = truthy(&d.rm) || truthy(&d.hotplug) || d.tran.as_deref() == Some("usb");
        let model = d.model.clone().unwrap_or_default().trim().to_string();
        let serial = d.serial.clone().unwrap_or_default().trim().to_string();
        let sector = d.log_sec.unwrap_or(512);
        let mk = |p: &Dev| {
            let mut mounts = vec![];
            collect_mounts(p, &mut mounts);
            let fs = p.fstype.clone().unwrap_or_default();
            Target {
                path: p.path.clone(),
                disk_path: d.path.clone(),
                size: p.size.unwrap_or(0),
                sector_size: sector,
                label: p.label.clone().unwrap_or_default(),
                maybe_kripta: fs.is_empty() && mounts.is_empty() && p.children.is_empty(),
                filesystem: fs,
                mount_points: mounts,
                removable,
                model: model.clone(),
                serial: serial.clone(),
                disk_number: None,
                partition_number: None,
                time_machine: false,
                fs_encrypted: false,
            }
        };
        let targets: Vec<Target> = if d.children.is_empty() {
            vec![mk(&d)]
        } else {
            d.children
                .iter()
                .filter(|c| c.kind == "part")
                // Escludi partizioni minuscole (es. riservate) e membri LVM/RAID.
                .filter(|c| c.size.unwrap_or(0) >= 8 * 1024 * 1024)
                .filter(|c| !matches!(c.fstype.as_deref(), Some("LVM2_member" | "linux_raid_member" | "swap")))
                .map(mk)
                .collect()
        };
        disks.push(Disk {
            path: d.path.clone(),
            model,
            serial,
            size: d.size.unwrap_or(0),
            removable,
            bus: d.tran.clone().unwrap_or_default(),
            targets,
        });
    }
    Ok(disks)
}

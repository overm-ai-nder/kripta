use super::{run, Disk, Target};
use plist::{Dictionary, Value};

fn plist_of(args: &[&str]) -> anyhow::Result<Dictionary> {
    let out = run("/usr/sbin/diskutil", args)?;
    Ok(Value::from_reader_xml(out.as_bytes())?.into_dictionary().unwrap_or_default())
}

fn s(d: &Dictionary, k: &str) -> String {
    d.get(k).and_then(Value::as_string).unwrap_or_default().trim().to_string()
}
fn n(d: &Dictionary, k: &str) -> u64 {
    d.get(k).and_then(|v| v.as_unsigned_integer()).unwrap_or(0)
}
fn b(d: &Dictionary, k: &str) -> bool {
    d.get(k).and_then(Value::as_boolean).unwrap_or(false)
}

/// Contenuti di partizione da non mostrare mai.
const SERVICE_CONTENT: &[&str] = &[
    "EFI",
    "Apple_Boot",
    "Apple_APFS_ISC",
    "Apple_APFS_Recovery",
    "Apple_partition_map",
    "Apple_Driver43",
    "Apple_Driver_ATAPI",
    "Microsoft Reserved",
    "Windows Recovery",
];

fn boot_physical_disks() -> Vec<String> {
    let mut v = vec![];
    if let Ok(info) = plist_of(&["info", "-plist", "/"]) {
        v.push(s(&info, "ParentWholeDisk"));
        if let Some(stores) = info.get("APFSPhysicalStores").and_then(Value::as_array) {
            for st in stores {
                if let Some(d) = st.as_dictionary() {
                    let p = s(d, "APFSPhysicalStore");
                    // disk0s2 -> disk0
                    let whole = match p.rfind('s') {
                        Some(i) if i > 4 && p[i + 1..].chars().all(|c| c.is_ascii_digit()) => p[..i].to_string(),
                        _ => p,
                    };
                    v.push(whole);
                }
            }
        }
    }
    v
}

pub fn list() -> anyhow::Result<Vec<Disk>> {
    let root = plist_of(&["list", "-plist"])?;
    let boot = boot_physical_disks();
    let mut disks = vec![];
    let entries = root.get("AllDisksAndPartitions").and_then(Value::as_array).cloned().unwrap_or_default();
    for e in entries {
        let Some(e) = e.as_dictionary() else { continue };
        let id = s(e, "DeviceIdentifier");
        if id.is_empty() || boot.contains(&id) {
            continue;
        }
        let Ok(info) = plist_of(&["info", "-plist", &id]) else { continue };
        if s(&info, "VirtualOrPhysical") == "Virtual" {
            continue; // contenitori APFS sintetizzati, immagini disco
        }
        let internal = b(&info, "Internal");
        let parts: Vec<Dictionary> = e
            .get("Partitions")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|p| p.as_dictionary().cloned()).collect())
            .unwrap_or_default();
        if internal && parts.iter().any(|p| s(p, "Content").starts_with("Apple_APFS")) {
            continue; // disco di sistema del Mac
        }
        let removable = !internal || b(&info, "RemovableMedia") || b(&info, "Removable") || b(&info, "Ejectable");
        let model = s(&info, "MediaName");
        let sector = n(&info, "DeviceBlockSize").max(512) as u32;
        let disk_path = format!("/dev/{id}");
        let mk = |p: &Dictionary| {
            let mount = s(p, "MountPoint");
            let label = s(p, "VolumeName");
            let mounts: Vec<String> = if mount.is_empty() { vec![] } else { vec![mount] };
            Target {
                path: format!("/dev/{}", s(p, "DeviceIdentifier")),
                disk_path: disk_path.clone(),
                size: n(p, "Size"),
                sector_size: sector,
                maybe_kripta: label.is_empty() && mounts.is_empty(),
                filesystem: if label.is_empty() { String::new() } else { s(p, "Content") },
                label,
                mount_points: mounts,
                removable,
                model: model.clone(),
                serial: String::new(),
                disk_number: None,
                partition_number: None,
            }
        };
        let targets: Vec<Target> = if parts.is_empty() {
            vec![mk(e)]
        } else {
            parts
                .iter()
                .filter(|p| !SERVICE_CONTENT.contains(&s(p, "Content").as_str()))
                .filter(|p| n(p, "Size") >= 8 * 1024 * 1024)
                .map(mk)
                .collect()
        };
        disks.push(Disk {
            path: disk_path,
            model,
            serial: String::new(),
            size: n(e, "Size"),
            removable,
            bus: s(&info, "BusProtocol"),
            targets,
        });
    }
    Ok(disks)
}

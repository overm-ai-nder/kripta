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

/// Volume di un contenitore APFS (che macOS presenta come disco "sintetizzato" separato).
#[derive(Debug, Default, Clone)]
struct ApfsVolume {
    name: String,
    mount: String,
    backup: bool,
    encrypted: bool,
}

/// Volumi APFS per partizione fisica (`disk4s2` → volumi del contenitore `disk5`), con ruolo e cifratura.
fn apfs_volumes(root: &Dictionary) -> std::collections::HashMap<String, Vec<ApfsVolume>> {
    use std::collections::HashMap;
    // Ruoli e cifratura dei volumi da `diskutil apfs list`.
    let mut info: HashMap<String, (bool, bool)> = HashMap::new();
    if let Ok(a) = plist_of(&["apfs", "list", "-plist"]) {
        for c in a.get("Containers").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_dictionary) {
            for v in c.get("Volumes").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_dictionary) {
                let roles = v.get("Roles").and_then(Value::as_array).cloned().unwrap_or_default();
                let backup = roles.iter().any(|r| r.as_string() == Some("Backup"));
                info.insert(s(v, "DeviceIdentifier"), (backup, b(v, "Encryption") || b(v, "FileVault")));
            }
        }
    }
    let mut out: HashMap<String, Vec<ApfsVolume>> = HashMap::new();
    for e in root.get("AllDisksAndPartitions").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_dictionary) {
        let Some(stores) = e.get("APFSPhysicalStores").and_then(Value::as_array) else { continue };
        let vols: Vec<ApfsVolume> = e
            .get("APFSVolumes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_dictionary)
            .map(|v| {
                let (backup, encrypted) = info.get(&s(v, "DeviceIdentifier")).copied().unwrap_or_default();
                ApfsVolume { name: s(v, "VolumeName"), mount: s(v, "MountPoint"), backup, encrypted }
            })
            .collect();
        for st in stores.iter().filter_map(Value::as_dictionary) {
            out.entry(s(st, "DeviceIdentifier")).or_default().extend(vols.iter().cloned());
        }
    }
    out
}

/// Punti di montaggio delle destinazioni Time Machine locali (copre i dischi HFS+ non APFS).
fn tm_mount_points() -> Vec<String> {
    plist_of_cmd("/usr/bin/tmutil", &["destinationinfo", "-X"])
        .ok()
        .and_then(|d| d.get("Destinations").and_then(Value::as_array).cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_dictionary)
        .map(|d| s(d, "MountPoint"))
        .filter(|m| !m.is_empty())
        .collect()
}

fn plist_of_cmd(cmd: &str, args: &[&str]) -> anyhow::Result<Dictionary> {
    let out = run(cmd, args)?;
    Ok(Value::from_reader_xml(out.as_bytes())?.into_dictionary().unwrap_or_default())
}

pub fn list() -> anyhow::Result<Vec<Disk>> {
    let root = plist_of(&["list", "-plist"])?;
    let boot = boot_physical_disks();
    let apfs = apfs_volumes(&root);
    // `tmutil` solo se serve (un volume esterno non APFS montato): la lista è letta ogni 3 secondi.
    let mut tm_mounts: Option<Vec<String>> = None;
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
        let mut mk = |p: &Dictionary| {
            let id = s(p, "DeviceIdentifier");
            let mount = s(p, "MountPoint");
            let mut label = s(p, "VolumeName");
            let mut mounts: Vec<String> = if mount.is_empty() { vec![] } else { vec![mount] };
            let mut filesystem = if label.is_empty() { String::new() } else { s(p, "Content") };
            let (mut time_machine, mut fs_encrypted) = (false, false);
            // Partizione APFS: nome, montaggio e ruolo stanno nei volumi del contenitore sintetizzato.
            // Senza questo la partizione sembrerebbe "senza file system" (possibile unità Kripta).
            let apfs_part = s(p, "Content") == "Apple_APFS";
            if let Some(vols) = apfs.get(&id) {
                label = vols.iter().map(|v| v.name.as_str()).filter(|n| !n.is_empty()).collect::<Vec<_>>().join(", ");
                mounts = vols.iter().map(|v| v.mount.clone()).filter(|m| !m.is_empty()).collect();
                filesystem = "APFS".into();
                let backups: Vec<&ApfsVolume> = vols.iter().filter(|v| v.backup).collect();
                time_machine = !backups.is_empty();
                fs_encrypted = time_machine && backups.iter().all(|v| v.encrypted);
            } else if apfs_part {
                filesystem = "APFS".into();
            }
            if !time_machine && !apfs_part && !mounts.is_empty() && !internal {
                let tm = tm_mounts.get_or_insert_with(tm_mount_points);
                time_machine = mounts.iter().any(|m| tm.contains(m));
            }
            Target {
                path: format!("/dev/{id}"),
                disk_path: disk_path.clone(),
                size: n(p, "Size"),
                sector_size: sector,
                maybe_kripta: label.is_empty() && mounts.is_empty() && filesystem.is_empty(),
                filesystem,
                label,
                mount_points: mounts,
                removable,
                model: model.clone(),
                serial: String::new(),
                disk_number: None,
                partition_number: None,
                time_machine,
                fs_encrypted,
            }
        };
        let targets: Vec<Target> = if parts.is_empty() {
            vec![mk(e)]
        } else {
            parts
                .iter()
                .filter(|p| !SERVICE_CONTENT.contains(&s(p, "Content").as_str()))
                .filter(|p| n(p, "Size") >= 8 * 1024 * 1024)
                .map(&mut mk)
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

#[cfg(test)]
mod tests {
    /// Elenco reale dei dischi (`cargo test -- --ignored --nocapture devices_list`).
    #[test]
    #[ignore]
    fn devices_list() {
        for d in super::list().unwrap() {
            println!("{} {} {}", d.path, d.model, d.bus);
            for t in d.targets {
                println!("   {} label={:?} fs={:?} mounts={:?} maybe_kripta={} tm={} enc={}", t.path, t.label, t.filesystem, t.mount_points, t.maybe_kripta, t.time_machine, t.fs_encrypted);
            }
        }
    }
}

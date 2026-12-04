//! Applicazione dei criteri di protezione USB al sistema operativo (processo privilegiato) e lettura
//! dello stato (anche senza privilegi).
//!
//! | Criterio | Windows | Linux | macOS |
//! |---|---|---|---|
//! | Blocco esecuzione automatica | `NoDriveTypeAutoRun=0xFF`, `NoAutorun=1`, `NoAutoplayfornonVolume=1` (HKLM, criteri) | dconf GNOME `autorun-never`, `automount-open=false`, bloccati | non esiste |
//! | Blocco nuovi dispositivi di input (BadUSB) | criteri di installazione dei dispositivi: classi HID e Tastiera negate ai nuovi dispositivi (non retroattivo, gli amministratori possono installare) | USBGuard: dispositivi presenti consentiti, archiviazione e hub consentiti, nuovi dispositivi con interfaccia HID bloccati | gestito da macOS («Consenti accessori», Assistente Tastiera) |
//!
//! | Scrittura solo sulle unità aziendali (fase 4) | criterio «Dischi rimovibili: nega accesso in scrittura» (`RemovableStorageDevices\{53f5630d-…}\Deny_Write=1`), sospeso da Kripta solo mentre cifra o monta un'unità aziendale | il servizio rimonta in sola lettura le unità USB montate in scrittura (controllo ogni 3 s) | come Linux, con `diskutil mount readOnly` |
//!
//! Kripta modifica solo i valori che crea; disattivando un criterio rimuove i propri valori.

use kripta_core::policy::Policy;
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Item {
    /// "autorun" o "hid".
    pub id: String,
    pub wanted: bool,
    /// "active", "inactive", "not_needed", "managed_by_os", "unavailable", "error".
    pub state: String,
    pub detail: String,
}

fn item(id: &str, wanted: bool, state: &str, detail: impl Into<String>) -> Item {
    Item { id: id.into(), wanted, state: state.into(), detail: detail.into() }
}

/// Applica i criteri (processo privilegiato). Restituisce lo stato risultante.
pub fn apply(p: &Policy) -> Vec<Item> {
    vec![apply_autorun(p.block_autorun), apply_hid(p.block_new_hid), apply_company(p)]
}

/// Stato attuale rispetto ai criteri desiderati (lettura, senza privilegi).
pub fn status(p: &Policy) -> Vec<Item> {
    vec![status_autorun(p.block_autorun), status_hid(p.block_new_hid), status_company(p.company_usb_only)]
}

// ---------------------------------------------------------------- scrittura solo sulle unità aziendali

static WRITE_LIFT: std::sync::Mutex<usize> = std::sync::Mutex::new(0);

/// Sospende il blocco di scrittura (Windows) finché il valore restituito esiste: serve a Kripta per
/// cifrare una nuova unità aziendale e per montare le unità aziendali. Su macOS/Linux il blocco
/// riguarda solo i file system montati, che Kripta non usa per queste operazioni.
pub struct WriteLift(bool);

pub fn allow_kripta_writes() -> WriteLift {
    #[cfg(windows)]
    {
        let e = crate::config::effective_policy();
        if e.locked && e.policy.company_usb_only {
            let mut n = WRITE_LIFT.lock().unwrap_or_else(|x| x.into_inner());
            if *n == 0 {
                win::delete(win::REMOVABLE, "Deny_Write");
            }
            *n += 1;
            return WriteLift(true);
        }
    }
    WriteLift(false)
}

impl Drop for WriteLift {
    fn drop(&mut self) {
        if !self.0 {
            return;
        }
        let mut n = WRITE_LIFT.lock().unwrap_or_else(|x| x.into_inner());
        *n = n.saturating_sub(1);
        #[cfg(windows)]
        if *n == 0 {
            let e = crate::config::effective_policy();
            if e.policy.company_usb_only {
                let _ = win::set_dword(win::REMOVABLE, "Deny_Write", 1);
            }
        }
    }
}

#[cfg(windows)]
fn apply_company(p: &Policy) -> Item {
    let on = p.company_usb_only;
    // Durante un'operazione Kripta in corso il valore viene ripristinato alla fine.
    if *WRITE_LIFT.lock().unwrap_or_else(|x| x.into_inner()) == 0 {
        let r = if on { win::set_dword(win::REMOVABLE, "Deny_Write", 1) } else {
            win::delete(win::REMOVABLE, "Deny_Write");
            Ok(())
        };
        if let Err(e) = r {
            return item("company_usb", on, "error", format!("{e:#}"));
        }
    }
    status_company(on)
}

#[cfg(windows)]
fn status_company(on: bool) -> Item {
    let active = win::get_dword(win::REMOVABLE, "Deny_Write") == Some(1);
    item("company_usb", on, if active { "active" } else { "inactive" }, "")
}

#[cfg(not(windows))]
fn apply_company(p: &Policy) -> Item {
    if p.company_usb_only {
        enforce_readonly(p);
    }
    status_company(p.company_usb_only)
}

#[cfg(not(windows))]
fn status_company(on: bool) -> Item {
    // Il controllo è eseguito dal servizio Kripta: attivo se il servizio è in esecuzione.
    #[cfg(unix)]
    let service = std::path::Path::new(crate::helper::unix::SERVICE_SOCKET).exists() || crate::util::is_elevated();
    item("company_usb", on, if on && service { "active" } else if on { "unavailable" } else { "inactive" }, "")
}

/// macOS/Linux: rimonta in sola lettura le unità USB montate in scrittura (processo privilegiato).
/// Le unità Kripta aziendali sbloccate sono volumi VeraCrypt (immagini/mapper), non toccati; i dischi
/// Time Machine sono esclusi secondo il criterio `time_machine`.
#[cfg(not(windows))]
pub fn enforce_readonly(p: &Policy) -> Vec<String> {
    let mut done = vec![];
    let Ok(disks) = crate::devices::list() else { return done };
    for t in disks.iter().filter(|d| d.removable).flat_map(|d| d.targets.iter()) {
        if t.mount_points.is_empty() || t.usb_ignored(p) {
            continue;
        }
        #[cfg(target_os = "macos")]
        // Per punto di montaggio: una partizione APFS può contenere più volumi.
        for mp in &t.mount_points {
            let info = crate::util::command("/usr/sbin/diskutil").args(["info", mp]).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
            let writable = info.lines().any(|l| l.contains("Volume Read-Only:") && l.contains("No"));
            let dev = info.lines().find_map(|l| l.trim().strip_prefix("Device Identifier:").map(|v| v.trim().to_string())).unwrap_or_default();
            if writable && !dev.is_empty() {
                let _ = crate::util::command("/usr/sbin/diskutil").args(["unmount", mp]).output();
                let ok = crate::util::command("/usr/sbin/diskutil").args(["mount", "readOnly", &format!("/dev/{dev}")]).output().map(|o| o.status.success()).unwrap_or(false);
                if ok {
                    done.push(mp.clone());
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
            for (mp, rw) in linux_mounts_of(&mounts, &t.path) {
                if rw {
                    let ok = crate::util::command("mount").args(["-o", "remount,ro", &mp]).output().map(|o| o.status.success()).unwrap_or(false);
                    if ok {
                        done.push(mp);
                    }
                }
            }
        }
    }
    done
}

/// Punti di montaggio di `dev` in /proc/mounts e se sono in scrittura.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn linux_mounts_of(proc_mounts: &str, dev: &str) -> Vec<(String, bool)> {
    proc_mounts
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 4 && f[0] == dev).then(|| (f[1].replace("\\040", " "), f[3].split(',').any(|o| o == "rw")))
        })
        .collect()
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
mod win {
    use std::process::Output;

    pub const EXPLORER: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
    pub const EXPLORER_POL: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer";
    pub const RESTRICT: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions";
    pub const HID_CLASS: &str = "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}";
    pub const KBD_CLASS: &str = "{4d36e96b-e325-11ce-bfc1-08002be10318}";
    /// Classe «Dischi rimovibili» dei criteri di accesso all'archiviazione rimovibile.
    pub const REMOVABLE: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";

    pub fn reg(args: &[&str]) -> std::io::Result<Output> {
        crate::util::command("reg.exe").args(args).output()
    }

    pub fn set_dword(key: &str, name: &str, v: u32) -> anyhow::Result<()> {
        let o = reg(&["add", key, "/v", name, "/t", "REG_DWORD", "/d", &v.to_string(), "/f"])?;
        if !o.status.success() {
            anyhow::bail!("reg add {key}\\{name}: {}", String::from_utf8_lossy(&o.stderr).trim());
        }
        Ok(())
    }

    pub fn set_sz(key: &str, name: &str, v: &str) -> anyhow::Result<()> {
        let o = reg(&["add", key, "/v", name, "/t", "REG_SZ", "/d", v, "/f"])?;
        if !o.status.success() {
            anyhow::bail!("reg add {key}\\{name}: {}", String::from_utf8_lossy(&o.stderr).trim());
        }
        Ok(())
    }

    pub fn delete(key: &str, name: &str) {
        let _ = reg(&["delete", key, "/v", name, "/f"]);
    }

    /// Valore DWORD (None se assente).
    pub fn get_dword(key: &str, name: &str) -> Option<u32> {
        let o = reg(&["query", key, "/v", name]).ok()?;
        if !o.status.success() {
            return None;
        }
        let out = String::from_utf8_lossy(&o.stdout);
        let line = out.lines().find(|l| l.contains(name))?;
        let hex = line.split_whitespace().last()?.trim_start_matches("0x");
        u32::from_str_radix(hex, 16).ok()
    }
}

#[cfg(windows)]
fn apply_autorun(on: bool) -> Item {
    use win::*;
    let r = (|| -> anyhow::Result<()> {
        if on {
            set_dword(EXPLORER, "NoDriveTypeAutoRun", 0xFF)?;
            set_dword(EXPLORER, "NoAutorun", 1)?;
            set_dword(EXPLORER_POL, "NoAutoplayfornonVolume", 1)?;
        } else {
            delete(EXPLORER, "NoDriveTypeAutoRun");
            delete(EXPLORER, "NoAutorun");
            delete(EXPLORER_POL, "NoAutoplayfornonVolume");
        }
        Ok(())
    })();
    match r {
        Ok(()) => status_autorun(on),
        Err(e) => item("autorun", on, "error", format!("{e:#}")),
    }
}

#[cfg(windows)]
fn status_autorun(on: bool) -> Item {
    use win::*;
    let active = get_dword(EXPLORER, "NoDriveTypeAutoRun") == Some(0xFF) && get_dword(EXPLORER, "NoAutorun") == Some(1);
    item("autorun", on, if active { "active" } else { "inactive" }, "")
}

#[cfg(windows)]
fn apply_hid(on: bool) -> Item {
    use win::*;
    let sub = format!(r"{RESTRICT}\DenyDeviceClasses");
    let r = (|| -> anyhow::Result<()> {
        if on {
            set_dword(RESTRICT, "DenyDeviceClasses", 1)?;
            set_dword(RESTRICT, "DenyDeviceClassesRetroactive", 0)?;
            set_dword(RESTRICT, "AllowAdminInstall", 1)?;
            set_sz(&sub, "KriptaHID", HID_CLASS)?;
            set_sz(&sub, "KriptaKeyboard", KBD_CLASS)?;
        } else {
            delete(&sub, "KriptaHID");
            delete(&sub, "KriptaKeyboard");
            // Il blocco delle classi resta solo se altri (es. un GPO) hanno valori propri nella sottochiave.
            let others = reg(&["query", &sub]).map(|o| String::from_utf8_lossy(&o.stdout).contains("REG_SZ")).unwrap_or(false);
            if !others {
                delete(RESTRICT, "DenyDeviceClasses");
                delete(RESTRICT, "DenyDeviceClassesRetroactive");
            }
        }
        Ok(())
    })();
    match r {
        Ok(()) => status_hid(on),
        Err(e) => item("hid", on, "error", format!("{e:#}")),
    }
}

#[cfg(windows)]
fn status_hid(on: bool) -> Item {
    use win::*;
    let sub = format!(r"{RESTRICT}\DenyDeviceClasses");
    let ours = win::reg(&["query", &sub, "/v", "KriptaHID"]).map(|o| o.status.success()).unwrap_or(false);
    let active = ours && get_dword(RESTRICT, "DenyDeviceClasses") == Some(1);
    item("hid", on, if active { "active" } else { "inactive" }, "")
}

// ---------------------------------------------------------------- Linux

#[cfg(target_os = "linux")]
mod lin {
    pub const DCONF_PROFILE: &str = "/etc/dconf/profile/user";
    pub const DCONF_KEYS: &str = "/etc/dconf/db/local.d/00-kripta";
    pub const DCONF_LOCKS: &str = "/etc/dconf/db/local.d/locks/kripta";
    pub const USBGUARD_PRESENT: &str = "/etc/usbguard/rules.d/50-kripta-presenti.conf";
    pub const USBGUARD_RULES: &str = "/etc/usbguard/rules.d/60-kripta.conf";

    pub fn which(cmd: &str) -> bool {
        std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).any(|d| d.join(cmd).is_file()))
            .unwrap_or(false)
            || ["/usr/bin", "/usr/sbin", "/bin", "/sbin"].iter().any(|d| std::path::Path::new(d).join(cmd).is_file())
    }

    pub fn run(cmd: &str, args: &[&str]) -> anyhow::Result<String> {
        let o = crate::util::command(cmd).args(args).output()?;
        if !o.status.success() {
            anyhow::bail!("{cmd} {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
        }
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// Contenuto dconf (chiavi e blocchi) per l'apertura automatica dei supporti.
pub fn dconf_files() -> (&'static str, &'static str) {
    (
        "# Kripta: nessuna esecuzione o apertura automatica dei supporti rimovibili\n[org/gnome/desktop/media-handling]\nautorun-never=true\nautomount-open=false\n",
        "/org/gnome/desktop/media-handling/autorun-never\n/org/gnome/desktop/media-handling/automount-open\n",
    )
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// Regole USBGuard di Kripta (dopo quelle dei dispositivi già presenti): archiviazione e hub consentiti,
/// nuovi dispositivi con un'interfaccia HID bloccati, il resto consentito.
pub fn usbguard_rules() -> &'static str {
    "# Kripta — protezione BadUSB (generato automaticamente: le modifiche vengono sovrascritte)\n\
     allow with-interface equals { 08:*:* }\n\
     allow with-interface equals { 09:00:* }\n\
     block with-interface one-of { 03:*:* }\n\
     allow\n"
}

#[cfg(target_os = "linux")]
fn apply_autorun(on: bool) -> Item {
    use lin::*;
    if !which("dconf") {
        return item("autorun", on, "not_needed", "dconf assente: nessun ambiente GNOME da configurare");
    }
    let r = (|| -> anyhow::Result<()> {
        if on {
            let (keys, locks) = dconf_files();
            std::fs::create_dir_all("/etc/dconf/db/local.d/locks")?;
            std::fs::create_dir_all("/etc/dconf/profile")?;
            let profile = std::fs::read_to_string(DCONF_PROFILE).unwrap_or_default();
            if profile.is_empty() {
                std::fs::write(DCONF_PROFILE, "user-db:user\nsystem-db:local\n")?;
            } else if !profile.lines().any(|l| l.trim() == "system-db:local") {
                std::fs::write(DCONF_PROFILE, format!("{}\nsystem-db:local\n", profile.trim_end()))?;
            }
            std::fs::write(DCONF_KEYS, keys)?;
            std::fs::write(DCONF_LOCKS, locks)?;
        } else {
            let _ = std::fs::remove_file(DCONF_KEYS);
            let _ = std::fs::remove_file(DCONF_LOCKS);
        }
        run("dconf", &["update"])?;
        Ok(())
    })();
    match r {
        Ok(()) => status_autorun(on),
        Err(e) => item("autorun", on, "error", format!("{e:#}")),
    }
}

#[cfg(target_os = "linux")]
fn status_autorun(on: bool) -> Item {
    use lin::*;
    if !which("dconf") {
        return item("autorun", on, "not_needed", "");
    }
    let active = std::path::Path::new(DCONF_KEYS).exists() && std::path::Path::new(DCONF_LOCKS).exists();
    item("autorun", on, if active { "active" } else { "inactive" }, "")
}

#[cfg(target_os = "linux")]
fn apply_hid(on: bool) -> Item {
    use lin::*;
    if !which("usbguard") {
        if !on {
            return item("hid", on, "inactive", "");
        }
        return item("hid", on, "unavailable", "USBGuard non installato (apt/dnf/zypper install usbguard)");
    }
    let r = (|| -> anyhow::Result<()> {
        if on {
            std::fs::create_dir_all("/etc/usbguard/rules.d")?;
            // Dispositivi presenti alla prima attivazione (tastiere e mouse in uso restano consentiti).
            if !std::path::Path::new(USBGUARD_PRESENT).exists() {
                let present = run("usbguard", &["generate-policy"])?;
                std::fs::write(USBGUARD_PRESENT, format!("# Kripta — dispositivi presenti all'attivazione\n{present}"))?;
            }
            std::fs::write(USBGUARD_RULES, usbguard_rules())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                for f in [USBGUARD_PRESENT, USBGUARD_RULES] {
                    let _ = std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600));
                }
            }
            run("systemctl", &["enable", "usbguard.service"])?;
            run("systemctl", &["restart", "usbguard.service"])?;
        } else {
            let _ = std::fs::remove_file(USBGUARD_RULES);
            let _ = std::fs::remove_file(USBGUARD_PRESENT);
            let _ = run("systemctl", &["restart", "usbguard.service"]);
        }
        Ok(())
    })();
    match r {
        Ok(()) => status_hid(on),
        Err(e) => item("hid", on, "error", format!("{e:#}")),
    }
}

#[cfg(target_os = "linux")]
fn status_hid(on: bool) -> Item {
    use lin::*;
    if !which("usbguard") {
        return item("hid", on, if on { "unavailable" } else { "inactive" }, if on { "USBGuard non installato" } else { "" });
    }
    let running = run("systemctl", &["is-active", "usbguard.service"]).map(|s| s.trim() == "active").unwrap_or(false);
    let active = running && std::path::Path::new(USBGUARD_RULES).exists();
    item("hid", on, if active { "active" } else { "inactive" }, "")
}

// ---------------------------------------------------------------- macOS

#[cfg(target_os = "macos")]
fn apply_autorun(on: bool) -> Item {
    status_autorun(on)
}
#[cfg(target_os = "macos")]
fn status_autorun(on: bool) -> Item {
    item("autorun", on, "not_needed", "macOS non esegue programmi dalle unità rimovibili")
}
#[cfg(target_os = "macos")]
fn apply_hid(on: bool) -> Item {
    status_hid(on)
}
#[cfg(target_os = "macos")]
fn status_hid(on: bool) -> Item {
    item("hid", on, "managed_by_os", "macOS chiede conferma per le nuove tastiere e (Apple silicon) per i nuovi accessori")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rules_content() {
        let r = usbguard_rules();
        // L'ordine conta (vince la prima regola): archiviazione e hub prima del blocco HID, «allow» finale.
        let a = r.find("08:*:*").unwrap();
        let b = r.find("block with-interface one-of { 03:*:* }").unwrap();
        assert!(a < b && r.trim_end().ends_with("allow"));
        let (k, l) = dconf_files();
        assert!(k.contains("autorun-never=true") && l.contains("automount-open"));
        let st = status(&Policy::default());
        assert_eq!(st.len(), 3);
        let m = "/dev/sdb1 /media/u/USB\\040KEY vfat rw,nosuid 0 0\n/dev/mapper/veracrypt1 /media/u/Kripta exfat rw 0 0\n/dev/sdc1 /mnt ext4 ro,relatime 0 0\n";
        assert_eq!(linux_mounts_of(m, "/dev/sdb1"), vec![("/media/u/USB KEY".to_string(), true)]);
        assert_eq!(linux_mounts_of(m, "/dev/sdc1"), vec![("/mnt".to_string(), false)]);
        assert!(linux_mounts_of(m, "/dev/sdd1").is_empty());
    }
}

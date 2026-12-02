//! Installazione e aggiornamento di VeraCrypt (e di FUSE-T su macOS).
//!
//! * **Installer inclusi nel pacchetto** di Kripta (cartella `veracrypt/` delle
//!   risorse, preparata da `scripts/fetch-veracrypt.py`): l'utente installa i
//!   componenti mancanti con un clic, anche senza Internet.
//! * **Aggiornamenti:** a ogni avvio Kripta legge l'ultima versione pubblicata
//!   (API GitHub di VeraCrypt o mirror interno) e, se è più recente di quella
//!   installata, propone l'aggiornamento: scarica l'installer, il file
//!   `veracrypt-<versione>-sha256sum.txt` e la sua firma.
//!
//! Sicurezza: il processo privilegiato installa **solo** file verificati da lui
//! stesso, senza fidarsi dell'interfaccia:
//! * VeraCrypt: la lista SHA-256 deve avere una firma OpenPGP valida della chiave
//!   ufficiale IDRIX incorporata in Kripta (`keys/veracrypt-idrix.asc`) e
//!   l'hash dell'installer deve comparire nella lista con lo stesso nome;
//! * FUSE-T: solo l'installer incluso nel pacchetto, con l'hash del manifest
//!   che si trova accanto all'eseguibile di Kripta.
//!
//! Prima della verifica l'installer viene copiato in una cartella privata del
//! processo privilegiato: l'utente non può sostituirlo tra verifica e installazione.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const GITHUB_RELEASE_API: &str = "https://api.github.com/repos/veracrypt/VeraCrypt/releases/latest";
const IDRIX_KEY: &str = include_str!("../keys/veracrypt-idrix.asc");
/// Impronta della chiave di firma ufficiale di VeraCrypt (IDRIX), pubblicata su veracrypt.fr.
pub const IDRIX_FINGERPRINT: &str = "5069A233D55A0EEB174A5FC3821ACD02680D16DE";

// ------------------------------------------------------------------ versioni

/// "VeraCrypt_1.26.31", "1.26.24", "VeraCrypt 1.26.7 (hotfix)" → [1, 26, 31]...
pub fn parse_version(s: &str) -> Vec<u32> {
    let start = s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len());
    s[start..]
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .next()
        .unwrap_or("")
        .split('.')
        .filter_map(|p| p.parse().ok())
        .collect()
}

pub fn newer(candidate: &str, installed: &str) -> bool {
    let (a, b) = (parse_version(candidate), parse_version(installed));
    !a.is_empty() && a > b
}

fn version_string(s: &str) -> String {
    parse_version(s).iter().map(|n| n.to_string()).collect::<Vec<_>>().join(".")
}

// ------------------------------------------------------------------ manifest degli installer inclusi

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFile {
    pub file: String,
    /// "veracrypt" o "fuse-t".
    pub component: String,
    /// Piattaforma: "windows-x64", "macos-fuse-t", "macos-macfuse", "Ubuntu-24.04-amd64", ...
    pub target: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub veracrypt_version: String,
    #[serde(default)]
    pub fuse_t_version: String,
    /// Lista SHA-256 firmata di VeraCrypt e relativa firma (nomi dei file).
    pub sums: String,
    pub sums_sig: String,
    pub files: Vec<ManifestFile>,
}

/// Cartella delle risorse, ricavata dalla posizione dell'eseguibile (come fa Tauri),
/// così anche il processo privilegiato la trova senza fidarsi dell'interfaccia.
pub fn resource_dir() -> Option<PathBuf> {
    if cfg!(debug_assertions) {
        if let Ok(p) = std::env::var("KRIPTA_RESOURCES") {
            return Some(PathBuf::from(p));
        }
    }
    let exe = std::env::current_exe().ok()?;
    let exe_dir = exe.parent()?;
    #[cfg(target_os = "macos")]
    let dir = exe_dir.join("../Resources");
    #[cfg(windows)]
    let dir = exe_dir.to_path_buf();
    #[cfg(target_os = "linux")]
    let dir = exe_dir.join("../lib/Kripta");
    Some(dir)
}

pub fn bundled() -> Option<(PathBuf, Manifest)> {
    let dir = resource_dir()?.join("veracrypt");
    let m: Manifest = serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).ok()?).ok()?;
    Some((dir, m))
}

// ------------------------------------------------------------------ piattaforma

#[cfg(target_os = "macos")]
pub fn fuse_status() -> (bool, bool) {
    let fuse_t = ["/usr/local/lib/libfuse-t.dylib", "/Library/Application Support/fuse-t", "/Library/Filesystems/fuse-t.fs"]
        .iter()
        .any(|p| Path::new(p).exists());
    let macfuse = Path::new("/Library/Filesystems/macfuse.fs").exists();
    (fuse_t, macfuse)
}

/// Pacchetti VeraCrypt adatti a questo computer, in ordine di preferenza.
pub fn targets() -> Vec<String> {
    #[cfg(windows)]
    {
        let arm = std::env::var("PROCESSOR_ARCHITECTURE").map(|a| a.eq_ignore_ascii_case("ARM64")).unwrap_or(false)
            || std::env::var("PROCESSOR_ARCHITEW6432").map(|a| a.eq_ignore_ascii_case("ARM64")).unwrap_or(false);
        vec![if arm { "windows-arm64".into() } else { "windows-x64".into() }]
    }
    #[cfg(target_os = "macos")]
    {
        // FUSE-T non richiede estensioni del kernel: è la scelta predefinita.
        // Chi ha già macFUSE (e non FUSE-T) riceve la versione standard.
        let (fuse_t, macfuse) = fuse_status();
        if macfuse && !fuse_t {
            vec!["macos-macfuse".into()]
        } else {
            vec!["macos-fuse-t".into()]
        }
    }
    #[cfg(target_os = "linux")]
    {
        linux_targets(&std::fs::read_to_string("/etc/os-release").unwrap_or_default(), std::env::consts::ARCH)
    }
}

/// Sceglie i pacchetti Linux in base a /etc/os-release.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn linux_targets(os_release: &str, arch: &str) -> Vec<String> {
    let get = |k: &str| {
        os_release
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .map(|v| v.trim().trim_matches('"').to_string())
            .unwrap_or_default()
    };
    let id = get("ID").to_lowercase();
    let like = get("ID_LIKE").to_lowercase();
    let ver = get("VERSION_ID");
    let codename = get("UBUNTU_CODENAME");
    let deb = match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => return vec![],
    };
    let rpm_ok = arch == "x86_64";
    let major: u32 = ver.split('.').next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut out = vec![];
    let ubuntu = |v: &str| format!("Ubuntu-{v}-{deb}");
    let ubuntu_from_codename = |c: &str| match c {
        "jammy" => Some("22.04"),
        "noble" => Some("24.04"),
        "resolute" => Some("26.04"),
        _ => None,
    };
    if id == "ubuntu" {
        if ["22.04", "24.04", "26.04", "26.10"].contains(&ver.as_str()) {
            out.push(ubuntu(&ver));
        }
        // Versioni intermedie: la LTS precedente più vicina.
        let n: f32 = ver.parse().unwrap_or(0.0);
        for v in ["26.04", "24.04", "22.04"] {
            if n >= v.parse::<f32>().unwrap() {
                out.push(ubuntu(v));
            }
        }
    } else if let Some(v) = ubuntu_from_codename(&codename) {
        // Derivate di Ubuntu (Mint, Pop!_OS, elementary, Zorin...).
        out.push(ubuntu(v));
    } else if id == "debian" || like.contains("debian") {
        if id == "debian" && major >= 13 {
            out.push(format!("Debian-13-{deb}"));
        }
        out.push(format!("Debian-12-{deb}"));
        if deb == "arm64" {
            out.push(format!("Debian-13-{deb}"));
        }
    } else if rpm_ok && id == "fedora" {
        if major >= 44 {
            out.push("Fedora-44-x86_64".into());
        }
        out.push("Fedora-43-x86_64".into());
    } else if rpm_ok && (id.contains("opensuse") || like.contains("suse")) {
        out.push("openSUSE-15-x86_64".into());
    } else if rpm_ok && (like.contains("rhel") || like.contains("centos") || like.contains("fedora")) {
        if major >= 8 {
            out.push("CentOS-8-x86_64".into());
        } else {
            out.push("CentOS-7-x86_64".into());
        }
    }
    out.dedup();
    out
}

/// Nome del file di VeraCrypt nella release ufficiale per una piattaforma.
pub fn asset_name(version: &str, target: &str) -> String {
    let v = version_string(version);
    match target {
        "windows-x64" => format!("VeraCrypt_Setup_x64_{v}.msi"),
        "windows-arm64" => format!("VeraCrypt_Setup_arm64_{v}.msi"),
        "macos-fuse-t" => format!("VeraCrypt_FUSE-T_{v}.dmg"),
        "macos-macfuse" => format!("VeraCrypt_{v}.dmg"),
        t => {
            let ext = if t.ends_with("amd64") || t.ends_with("arm64") { "deb" } else { "rpm" };
            format!("veracrypt-{v}-{t}.{ext}")
        }
    }
}

pub fn sums_name(version: &str) -> String {
    format!("veracrypt-{}-sha256sum.txt", version_string(version))
}

// ------------------------------------------------------------------ verifica

pub fn sha256_file(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Verifica la firma OpenPGP (IDRIX) della lista SHA-256 di VeraCrypt.
pub fn verify_sums_signature(sums: &[u8], sig: &[u8]) -> Result<()> {
    use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};
    use pgp::types::KeyDetails;
    let (key, _) = SignedPublicKey::from_string(IDRIX_KEY).context("chiave IDRIX")?;
    if hex::encode_upper(key.fingerprint().as_bytes()) != IDRIX_FINGERPRINT {
        bail!(crate::m!("err.vc_signature"));
    }
    let signature = if sig.starts_with(b"-----BEGIN") {
        DetachedSignature::from_string(std::str::from_utf8(sig).unwrap_or("")).map(|(s, _)| s)
    } else {
        DetachedSignature::from_bytes(sig)
    }
    .map_err(|_| anyhow::anyhow!(crate::m!("err.vc_signature")))?;
    if signature.verify(&key, sums).is_ok() || key.public_subkeys.iter().any(|sk| signature.verify(sk, sums).is_ok()) {
        return Ok(());
    }
    bail!(crate::m!("err.vc_signature"))
}

/// Hash atteso per `file_name` nella lista (i nomi della release usano "." al posto degli spazi).
pub fn expected_hash(sums: &str, file_name: &str) -> Option<String> {
    let norm = |s: &str| s.trim().replace(' ', ".");
    sums.trim_start_matches('\u{feff}').lines().find_map(|l| {
        let l = l.trim_start_matches('\u{feff}');
        let (hash, name) = l.split_once(char::is_whitespace)?;
        let name = name.trim().trim_start_matches('*');
        (norm(name) == norm(file_name) && hash.len() == 64).then(|| hash.to_ascii_lowercase())
    })
}

// ------------------------------------------------------------------ installazione (processo privilegiato)

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InstallResult {
    pub installed: Vec<String>,
    pub version: String,
    pub reboot_required: bool,
}

/// Cartella privata del processo privilegiato per le copie verificate.
fn private_dir() -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("kripta-setup-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

fn copy_and_check(src: &Path, dir: &Path, name: &str, sha256: &str) -> Result<PathBuf> {
    let dst = dir.join(name);
    std::fs::copy(src, &dst).with_context(|| crate::m!("err.open_device", src.display()))?;
    if !sha256_file(&dst)?.eq_ignore_ascii_case(sha256) {
        bail!(crate::m!("err.vc_hash", name));
    }
    Ok(dst)
}

/// Installa i componenti mancanti o aggiorna VeraCrypt.
///
/// * `installer` vuoto: usa l'installer di VeraCrypt incluso nel pacchetto;
/// * altrimenti `installer` è un file scaricato, `sums`/`sums_sig` la lista firmata.
pub fn install(installer: &str, sums: &str, sums_sig: &[u8], progress: &dyn Fn(f64, String)) -> Result<InstallResult> {
    let dir = private_dir()?;
    let r = install_inner(&dir, installer, sums, sums_sig, progress);
    let _ = std::fs::remove_dir_all(&dir);
    r
}

fn install_inner(dir: &Path, installer: &str, sums: &str, sums_sig: &[u8], progress: &dyn Fn(f64, String)) -> Result<InstallResult> {
    let mut res = InstallResult::default();
    let bundle = bundled();

    // macOS: FUSE-T (incluso nel pacchetto) se non c'è né FUSE-T né macFUSE.
    #[cfg(target_os = "macos")]
    {
        let (fuse_t, macfuse) = fuse_status();
        if !fuse_t && !macfuse {
            let (bdir, m) = bundle.as_ref().context(crate::m!("err.fuse_missing"))?;
            let f = m.files.iter().find(|f| f.component == "fuse-t").context(crate::m!("err.fuse_missing"))?;
            progress(10.0, crate::m!("prog.install_fuse"));
            let pkg = copy_and_check(&bdir.join(&f.file), dir, &f.file, &f.sha256)?;
            run_checked("installer", &["-pkg", &pkg.to_string_lossy(), "-target", "/"])?;
            res.installed.push(format!("FUSE-T {}", m.fuse_t_version));
        }
    }

    // VeraCrypt: file e lista firmata, dal pacchetto o scaricati.
    let (src, name, sums_text, sig): (PathBuf, String, String, Vec<u8>) = if installer.is_empty() {
        let (bdir, m) = bundle.as_ref().context(crate::m!("err.vc_no_installer"))?;
        let wanted = targets();
        let f = wanted
            .iter()
            .find_map(|t| m.files.iter().find(|f| f.component == "veracrypt" && &f.target == t))
            .context(crate::m!("err.vc_no_installer"))?;
        (
            bdir.join(&f.file),
            f.file.clone(),
            std::fs::read_to_string(bdir.join(&m.sums))?,
            std::fs::read(bdir.join(&m.sums_sig))?,
        )
    } else {
        let p = PathBuf::from(installer);
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        (p, name, sums.to_string(), sums_sig.to_vec())
    };
    progress(30.0, crate::m!("prog.verify_installer"));
    verify_sums_signature(sums_text.as_bytes(), &sig)?;
    let hash = expected_hash(&sums_text, &name).with_context(|| crate::m!("err.vc_hash", &name))?;
    let file = copy_and_check(&src, dir, &name, &hash)?;
    progress(50.0, crate::m!("prog.install_vc"));
    res.reboot_required = install_package_file(&file, dir)?;
    res.version = crate::veracrypt::info("").version;
    res.installed.push(format!("VeraCrypt {}", res.version));
    progress(100.0, String::new());
    Ok(res)
}

fn run_checked(cmd: &str, args: &[&str]) -> Result<std::process::Output> {
    let out = crate::util::command(cmd).args(args).output().with_context(|| crate::m!("err.tool_missing", cmd))?;
    if !out.status.success() {
        let msg = format!("{} {}", String::from_utf8_lossy(&out.stderr).trim(), String::from_utf8_lossy(&out.stdout).trim());
        let tail: String = msg.trim().chars().rev().take(300).collect::<Vec<_>>().into_iter().rev().collect();
        bail!(crate::m!("err.tool_failed", cmd, tail));
    }
    Ok(out)
}

/// Installa il pacchetto verificato. Restituisce `true` se serve un riavvio.
fn install_package_file(file: &Path, dir: &Path) -> Result<bool> {
    let f = file.to_string_lossy().to_string();
    #[cfg(windows)]
    {
        let _ = dir;
        let log = std::env::temp_dir().join("kripta-veracrypt-msi.log");
        let out = crate::util::command("msiexec.exe")
            .args(["/i", &f, "/qn", "/norestart", "ACCEPTLICENSE=YES", "/l*v", &log.to_string_lossy()])
            .output()
            .with_context(|| crate::m!("err.tool_missing", "msiexec"))?;
        return match out.status.code() {
            Some(0) => Ok(false),
            Some(3010) | Some(1641) => Ok(true),
            Some(1602) => bail!(crate::m!("err.auth_cancelled")),
            c => bail!(crate::m!("err.tool_failed", "msiexec", format!("{} ({})", c.unwrap_or(-1), log.display()))),
        };
    }
    #[cfg(target_os = "macos")]
    {
        let mnt = dir.join("mnt");
        std::fs::create_dir_all(&mnt)?;
        let m = mnt.to_string_lossy().to_string();
        run_checked("hdiutil", &["attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint", &m, &f])?;
        let r = (|| {
            let pkg = std::fs::read_dir(&mnt)?
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .find(|p| p.extension().map(|x| x == "pkg" || x == "mpkg").unwrap_or(false))
                .context(crate::m!("err.vc_no_installer"))?;
            run_checked("installer", &["-pkg", &pkg.to_string_lossy(), "-target", "/"])?;
            Ok(false)
        })();
        let _ = crate::util::command("hdiutil").args(["detach", &m, "-force"]).output();
        return r;
    }
    #[cfg(target_os = "linux")]
    {
        let _ = dir;
        let have = |c: &str| {
            ["/usr/bin", "/bin", "/usr/sbin", "/sbin"].iter().any(|d| Path::new(d).join(c).exists())
        };
        if f.ends_with(".deb") {
            if have("apt-get") {
                let out = crate::util::command("apt-get")
                    .env("DEBIAN_FRONTEND", "noninteractive")
                    .args(["install", "-y", "--no-install-recommends", &f])
                    .output()?;
                if out.status.success() {
                    return Ok(false);
                }
            }
            run_checked("dpkg", &["-i", &f]).or_else(|_| run_checked("apt-get", &["-f", "install", "-y"]))?;
            return Ok(false);
        }
        if have("dnf") {
            run_checked("dnf", &["install", "-y", "--nogpgcheck", &f])?;
        } else if have("zypper") {
            run_checked("zypper", &["--non-interactive", "install", "--allow-unsigned-rpm", &f])?;
        } else if have("yum") {
            run_checked("yum", &["install", "-y", "--nogpgcheck", &f])?;
        } else {
            run_checked("rpm", &["-Uvh", &f])?;
        }
        Ok(false)
    }
}

// ------------------------------------------------------------------ ultima versione online (processo utente)

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Release {
    pub version: String,
    pub assets: Vec<(String, String)>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}
#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

fn http() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(concat!("Kripta/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(std::time::Duration::from_secs(10))
        .build()?)
}

pub async fn latest_release(api: &str) -> Result<Release> {
    let url = if api.trim().is_empty() { GITHUB_RELEASE_API } else { api.trim() };
    let r: GhRelease = http()?
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .timeout(std::time::Duration::from_secs(20))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    if r.draft || r.prerelease || parse_version(&r.tag_name).is_empty() {
        bail!(crate::m!("err.vc_release"));
    }
    Ok(Release {
        version: version_string(&r.tag_name),
        assets: r.assets.into_iter().map(|a| (a.name, a.browser_download_url)).collect(),
    })
}

pub struct Download {
    pub installer: PathBuf,
    pub sums: String,
    pub sums_sig: Vec<u8>,
}

async fn fetch_bytes(c: &reqwest::Client, url: &str) -> Result<Vec<u8>> {
    Ok(c.get(url).send().await?.error_for_status()?.bytes().await?.to_vec())
}

/// Scarica e verifica (firma + hash) l'installer della release per questo computer.
pub async fn download(rel: &Release, dir: &Path, progress: &(dyn Fn(f64, String) + Send + Sync)) -> Result<Download> {
    use futures_util::StreamExt;
    let url_of = |name: &str| rel.assets.iter().find(|(n, _)| n == name).map(|(_, u)| u.clone());
    let (name, url) = targets()
        .iter()
        .find_map(|t| {
            let n = asset_name(&rel.version, t);
            url_of(&n).map(|u| (n, u))
        })
        .context(crate::m!("err.vc_no_installer"))?;
    let sums_n = sums_name(&rel.version);
    let sums_url = url_of(&sums_n).context(crate::m!("err.vc_release"))?;
    let sig_url = url_of(&format!("{sums_n}.sig")).context(crate::m!("err.vc_release"))?;
    let c = http()?;
    let sums = fetch_bytes(&c, &sums_url).await?;
    let sig = fetch_bytes(&c, &sig_url).await?;
    verify_sums_signature(&sums, &sig)?;
    let sums = String::from_utf8_lossy(&sums).into_owned();
    let expected = expected_hash(&sums, &name).with_context(|| crate::m!("err.vc_hash", &name))?;

    std::fs::create_dir_all(dir)?;
    let dst = dir.join(&name);
    let resp = c.get(&url).send().await?.error_for_status()?;
    let total = resp.content_length().unwrap_or(0);
    let mut file = std::fs::File::create(&dst)?;
    let mut stream = resp.bytes_stream();
    let mut done = 0u64;
    let mut hasher = Sha256::new();
    let mut last = std::time::Instant::now();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        std::io::Write::write_all(&mut file, &chunk)?;
        hasher.update(&chunk);
        done += chunk.len() as u64;
        if last.elapsed().as_millis() > 300 && total > 0 {
            last = std::time::Instant::now();
            progress(done as f64 * 100.0 / total as f64, crate::m!("prog.download", done, total));
        }
    }
    drop(file);
    if hex::encode(hasher.finalize()) != expected {
        let _ = std::fs::remove_file(&dst);
        bail!(crate::m!("err.vc_hash", &name));
    }
    Ok(Download { installer: dst, sums, sums_sig: sig })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("VeraCrypt_1.26.31"), vec![1, 26, 31]);
        assert_eq!(parse_version("VeraCrypt 1.26.7 (hotfix)"), vec![1, 26, 7]);
        assert!(newer("1.26.31", "1.26.24"));
        assert!(newer("1.26.31", "1.25.9"));
        assert!(!newer("1.26.24", "1.26.24"));
        assert!(newer("1.26.24", ""));
        assert!(!newer("", "1.0"));
    }

    #[test]
    fn asset_names() {
        assert_eq!(asset_name("1.26.31", "windows-x64"), "VeraCrypt_Setup_x64_1.26.31.msi");
        assert_eq!(asset_name("1.26.31", "macos-fuse-t"), "VeraCrypt_FUSE-T_1.26.31.dmg");
        assert_eq!(asset_name("1.26.31", "Ubuntu-24.04-amd64"), "veracrypt-1.26.31-Ubuntu-24.04-amd64.deb");
        assert_eq!(asset_name("1.26.31", "Fedora-44-x86_64"), "veracrypt-1.26.31-Fedora-44-x86_64.rpm");
    }

    #[test]
    fn linux_selection() {
        let ub = "ID=ubuntu\nVERSION_ID=\"24.04\"\nUBUNTU_CODENAME=noble\n";
        assert_eq!(linux_targets(ub, "x86_64")[0], "Ubuntu-24.04-amd64");
        let ub25 = "ID=ubuntu\nVERSION_ID=\"25.10\"\n";
        assert_eq!(linux_targets(ub25, "x86_64")[0], "Ubuntu-24.04-amd64");
        let mint = "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22\"\nUBUNTU_CODENAME=noble\n";
        assert_eq!(linux_targets(mint, "x86_64")[0], "Ubuntu-24.04-amd64");
        let deb = "ID=debian\nVERSION_ID=\"13\"\n";
        assert_eq!(linux_targets(deb, "x86_64")[0], "Debian-13-amd64");
        let fed = "ID=fedora\nVERSION_ID=44\n";
        assert_eq!(linux_targets(fed, "x86_64")[0], "Fedora-44-x86_64");
        let rocky = "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n";
        assert_eq!(linux_targets(rocky, "x86_64")[0], "CentOS-8-x86_64");
        let suse = "ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\nVERSION_ID=\"15.6\"\n";
        assert_eq!(linux_targets(suse, "x86_64")[0], "openSUSE-15-x86_64");
        assert!(linux_targets("ID=arch\n", "x86_64").is_empty());
    }

    #[test]
    fn official_signature() {
        let sums = include_bytes!("../tests/fixtures/veracrypt-1.26.31-sha256sum.txt");
        let sig = include_bytes!("../tests/fixtures/veracrypt-1.26.31-sha256sum.txt.sig");
        verify_sums_signature(sums, sig).expect("firma IDRIX valida");
        // Lista alterata → firma non valida.
        let mut bad = sums.to_vec();
        let i = bad.iter().position(|&b| b == b'A').unwrap();
        bad[i] = b'B';
        assert!(verify_sums_signature(&bad, sig).is_err());
        let text = String::from_utf8_lossy(sums);
        assert_eq!(
            expected_hash(&text, "VeraCrypt_Setup_x64_1.26.31.msi").unwrap(),
            "6b0dbcc1d691".to_string() + &expected_hash(&text, "VeraCrypt_Setup_x64_1.26.31.msi").unwrap()[12..]
        );
        assert!(expected_hash(&text, "VeraCrypt.Setup.1.26.31.exe").is_some());
        assert!(expected_hash(&text, "nonexistent.msi").is_none());
    }
}

#[cfg(test)]
mod bundle_tests {
    use super::*;

    /// Gli installer preparati da scripts/fetch-veracrypt.py superano la stessa verifica
    /// eseguita dal processo privilegiato (firma IDRIX + hash). Saltato se non presenti.
    #[test]
    fn bundled_installers_verify() {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/veracrypt");
        for os in ["macos", "windows", "linux"] {
            let dir = base.join(os);
            let Ok(raw) = std::fs::read(dir.join("manifest.json")) else { continue };
            let m: Manifest = serde_json::from_slice(&raw).unwrap();
            let sums = std::fs::read_to_string(dir.join(&m.sums)).unwrap();
            verify_sums_signature(sums.as_bytes(), &std::fs::read(dir.join(&m.sums_sig)).unwrap()).unwrap();
            for f in &m.files {
                let actual = sha256_file(&dir.join(&f.file)).unwrap();
                assert_eq!(actual, f.sha256, "{}", f.file);
                if f.component == "veracrypt" {
                    assert_eq!(expected_hash(&sums, &f.file).as_deref(), Some(actual.as_str()), "{}", f.file);
                    assert_eq!(asset_name(&m.veracrypt_version, &f.target), f.file);
                }
            }
        }
    }
}

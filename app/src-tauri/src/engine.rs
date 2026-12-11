//! Operazioni privilegiate (eseguite come root/amministratore).

use crate::config::Config;
use crate::devices::{self, Target};
use crate::protocol::*;
use crate::rawio::RawDevice;
use crate::veracrypt;
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use kripta_core::escrow::{parse_public_key, seal, EscrowSecret};
use kripta_core::fidoblock::{FidoBlock, FidoSecret, FIDO_OFFSET, FIDO_SIZE};
use kripta_core::orgblock::{OrgBlock, OrgSecret, ORG_OFFSET, ORG_SIZE};
use kripta_core::profile::{apply_keyfiles, Params, Profile};
use kripta_core::slot::{Slot, SLOT_OFFSET, SLOT_SIZE};
use kripta_core::vcheader::{VolumeHeader, HEADER_GROUP_SIZE, HEADER_SIZE};
use kripta_core::{make_recovery_material, validate_password, RecoveryKey};
use rand::rngs::OsRng;
use rand::{RngCore, SeedableRng};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Instant;
use zeroize::Zeroizing;

/// Richiesta di interruzione dell'operazione in corso (inviata dall'interfaccia).
pub const CANCEL_NONE: u8 = 0;
/// Interrompe la cancellazione sicura e prosegue con la cifratura (come in modalità rapida).
pub const CANCEL_SKIP: u8 = 1;
/// Annulla l'operazione: l'unità resta senza volume e va cifrata o formattata di nuovo.
pub const CANCEL_ABORT: u8 = 2;

pub fn cancel_code(word: &str) -> Option<u8> {
    match word.trim() {
        "skip" => Some(CANCEL_SKIP),
        "abort" => Some(CANCEL_ABORT),
        _ => None,
    }
}

pub fn cancel_word(code: u8) -> Option<&'static str> {
    match code {
        CANCEL_SKIP => Some("skip"),
        CANCEL_ABORT => Some("abort"),
        _ => None,
    }
}

pub type Emit<'a> = &'a dyn Fn(Event);

fn progress(emit: Emit, phase: &str, pct: f64, detail: impl Into<String>) {
    emit(Event::Progress { phase: phase.into(), pct, detail: detail.into() });
}

/// Esegue una richiesta ed emette gli eventi (sempre terminati da Done/Error).
/// `cancel`: richiesta di interruzione che l'interfaccia può impostare durante l'esecuzione.
pub fn handle_with_cancel(req: &Request, emit: Emit, cancel: &AtomicU8) {
    let r = match req {
        Request::Encrypt { target, password, full_wipe, kit, label } => {
            encrypt(target, password, *full_wipe, *kit, label, emit, cancel).map(|r| serde_json::to_value(r).unwrap())
        }
        Request::Probe { target } => probe(target).map(|r| serde_json::to_value(r).unwrap()),
        Request::Unlock { target, password, uid, gid, keyfile } => {
            unlock(target, password, keyfile.as_deref(), *uid, *gid).map(|r| serde_json::to_value(r).unwrap())
        }
        Request::FidoUnlock { target, pin, uid, gid } => crate::fido::open()
            .and_then(|a| fido_unlock(target, pin.as_deref(), *uid, *gid, emit, &*a))
            .map(|r| serde_json::to_value(r).unwrap()),
        Request::FidoEnroll { target, password, keyfile, pin, label } => {
            crate::fido::open().and_then(|a| fido_enroll(target, password, keyfile.as_deref(), pin.as_deref(), label, emit, &*a))
        }
        Request::FidoRemove { target, id } => fido_remove(target, id).map(|_| serde_json::json!({})),
        Request::FidoDevices => Ok(fido_devices()),
        Request::AutoUnlock { target, uid, gid } => auto_unlock(target, *uid, *gid).map(|r| serde_json::to_value(r).unwrap()),
        Request::ExportKeyfile { volume_id } => export_keyfile(volume_id),
        Request::ServerSync => crate::company::sync(),
        Request::QueueDeposit { submission } => crate::company::queue_deposit(submission).map(|_| serde_json::json!({})),
        Request::Report { kind, detail } => crate::company::report(kind, detail).map(|_| serde_json::json!({})),
        Request::Lock { target, mount_point } => lock(target, mount_point).map(|_| serde_json::json!({})),
        Request::Recover { target, recovery_key, new_password } => {
            recover(target, recovery_key, new_password, emit).map(|r| serde_json::to_value(r).unwrap())
        }
        Request::ChangePassword { target, old_password, new_password, keyfile } => {
            change_password(target, old_password, new_password, keyfile.as_deref()).map(|n| serde_json::json!({ "fido_cleared": n }))
        }
        Request::Partition { disk, expected_size, scheme, parts } => {
            crate::partition::execute(disk, *expected_size, scheme, parts, emit).map(|t| serde_json::json!({ "targets": t }))
        }
        Request::InstallConfig { data } => {
            crate::config::install_package(data.as_bytes()).map(|r| serde_json::to_value(r).unwrap())
        }
        Request::InstallVeraCrypt { installer, sums, sums_sig } => {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(sums_sig)
                .map_err(anyhow::Error::from)
                .and_then(|sig| {
                    crate::vcsetup::install(installer, sums, &sig, &|pct, detail| progress(emit, "install", pct, detail))
                })
                .map(|r| serde_json::to_value(r).unwrap())
        }
        Request::ApplyPolicy { signed } => crate::config::install_signed_policy(signed).map(apply_effective),
        Request::SetPersonalPolicy { policy } => crate::config::set_personal_policy(policy).map(apply_effective),
        Request::ReapplyPolicy => Ok(apply_effective(crate::config::effective_policy())),
        Request::UpdateInstall => crate::appupdate::install_privileged(&|pct| progress(emit, "download", pct, "")),
        Request::SetRole { role, mode } => set_role(role, mode).map(|r| serde_json::to_value(r).unwrap()),
        Request::UninstallCheck => Ok(serde_json::to_value(crate::uninstall::check()).unwrap()),
        Request::Uninstall { delete_server_data } => uninstall(*delete_server_data),
        Request::SetupServer { hosts, port, organization, admin_user, admin_password, storage } => {
            setup_server(hosts, *port, organization, admin_user, admin_password, storage.clone())
        }
    };
    match r {
        Ok(result) => emit(Event::Done { result }),
        Err(e) => emit(Event::Error { message: format!("{e:#}") }),
    }
}

/// Applica i criteri in vigore e restituisce criteri e stato per l'interfaccia.
fn apply_effective(e: crate::config::EffectivePolicy) -> serde_json::Value {
    let items = if e.source == "none" { crate::protect::status(&e.policy) } else { crate::protect::apply(&e.policy) };
    serde_json::json!({ "effective": e, "items": items })
}

/// Servizio privilegiato: riapplica i criteri ogni 10 minuti (un amministratore locale che li
/// modifica a mano li vede ripristinati).
/// Sulle postazioni aziendali sincronizza anche con il server (registrazione, coda delle chiavi,
/// criteri firmati): è il servizio, non l'interfaccia, a parlare con il server.
pub fn reapply_loop() {
    crate::appupdate::auto_loop();
    std::thread::spawn(|| loop {
        if crate::role::load().is_some_and(|r| r.is_enterprise()) {
            if let Err(e) = crate::company::sync() {
                eprintln!("sincronizzazione con il server: {e:#}");
            }
        }
        let e = crate::config::effective_policy();
        if e.source != "none" {
            let _ = crate::protect::apply(&e.policy);
        }
        std::thread::sleep(std::time::Duration::from_secs(600));
    });
    // «Scrittura solo sulle unità aziendali» su macOS/Linux: controllo frequente delle unità montate.
    #[cfg(not(windows))]
    std::thread::spawn(|| loop {
        if company_only() {
            for m in crate::protect::enforce_readonly(&crate::config::effective_policy().policy) {
                eprintln!("unità rimontata in sola lettura: {m}");
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(3));
    });
}

fn vc_path(cfg: Option<&Config>) -> Result<std::path::PathBuf> {
    veracrypt::locate(cfg.map(|c| c.veracrypt_path.as_str()).unwrap_or("")).context(m!("err.vc_missing"))
}

/// Configurazione richiesta dalla modalità attuale: `None` per il client personale (nessun server),
/// obbligatoria per il client aziendale.
fn mode_config() -> Result<Option<Config>> {
    match crate::role::load() {
        Some(r) if r.is_personal() => Ok(None),
        Some(r) if r.is_enterprise() => Ok(Some(Config::load()?)),
        Some(_) => bail!(m!("err.role_is_server")),
        None => bail!(m!("err.role_missing")),
    }
}

fn set_role(role: &str, mode: &str) -> Result<crate::role::RoleInfo> {
    use crate::role::{Mode, Role};
    let role = match role {
        "server" => Role::Server,
        "client" => Role::Client,
        _ => bail!(m!("err.role_mode")),
    };
    let mode = match mode {
        "personal" => Some(Mode::Personal),
        "enterprise" => Some(Mode::Enterprise),
        _ => None,
    };
    if role == Role::Server {
        // Il ruolo server si imposta solo completando la configurazione del server.
        bail!(m!("err.role_server_setup"));
    }
    crate::role::set_from_ui(role, mode)
}

/// Configurazione iniziale del server dall'interfaccia (processo privilegiato).
pub fn setup_server(
    hosts: &[String],
    port: u16,
    organization: &str,
    admin_user: &str,
    admin_password: &str,
    storage: Option<kripta_escrow::db::StorageConfig>,
) -> Result<serde_json::Value> {
    if let Some(r) = crate::role::load() {
        if r.role != crate::role::Role::Server {
            bail!(m!("err.role_already_set"));
        }
    }
    let summary = kripta_escrow::init(&kripta_escrow::InitOptions {
        dir: kripta_escrow::default_dir(),
        info_file: kripta_escrow::default_info_file(),
        hosts: hosts.to_vec(),
        port,
        organization: organization.trim().to_string(),
        admin_user: admin_user.trim().to_string(),
        admin_password: admin_password.to_string(),
        storage,
    })?;
    kripta_escrow::service::install(&std::env::current_exe()?, &["server"], &summary.config_path, port)
        .context(m!("err.server_service"))?;
    crate::role::set_server()?;
    Ok(serde_json::to_value(&summary)?)
}

fn read_header(dev: &mut RawDevice, offset: u64) -> Result<[u8; HEADER_SIZE]> {
    let v = dev.read_region(offset, HEADER_SIZE)?;
    Ok(v.try_into().unwrap())
}

fn read_slot(dev: &mut RawDevice) -> Result<Option<Slot>> {
    Ok(Slot::parse(&dev.read_region(SLOT_OFFSET, SLOT_SIZE)?))
}

fn read_org(dev: &mut RawDevice) -> Result<Option<OrgBlock>> {
    Ok(OrgBlock::parse(&dev.read_region(ORG_OFFSET, ORG_SIZE)?))
}

fn read_fido(dev: &mut RawDevice) -> Result<Option<FidoBlock>> {
    Ok(FidoBlock::parse(&dev.read_region(FIDO_OFFSET, FIDO_SIZE)?))
}

fn write_fido(dev: &mut RawDevice, b: &FidoBlock) -> Result<()> {
    dev.write_region(FIDO_OFFSET, &b.to_bytes().map_err(|e| anyhow::anyhow!(e.to_string()))?)?;
    dev.sync()
}

/// Dopo un cambio di password le chiavette registrate custodiscono quella vecchia: vanno rimosse
/// (l'utente le registra di nuovo). Restituisce quante erano.
fn clear_fido(dev: &mut RawDevice) -> Result<usize> {
    let n = read_fido(dev)?.map(|b| b.entries.len()).unwrap_or(0);
    if n > 0 {
        dev.write_region(FIDO_OFFSET, &[0u8; FIDO_SIZE])?;
        dev.sync()?;
    }
    Ok(n)
}

/// Chiavette consentite su questa postazione? (aziendale: deciso dal server; personale: sempre).
fn fido_allowed() -> bool {
    let e = crate::config::effective_policy();
    !e.locked || e.policy.allow_security_keys
}

fn require_kripta(dev: &mut RawDevice) -> Result<Slot> {
    read_slot(dev)?.context(m!("err.not_kripta"))
}

/// Password del volume ed eventuale keyfile (profilo Massimo).
struct VolSecret {
    password: Zeroizing<String>,
    keyfile: Option<Zeroizing<Vec<u8>>>,
}

impl VolSecret {
    #[cfg(test)]
    fn plain(p: &str) -> Self {
        VolSecret { password: Zeroizing::new(p.to_string()), keyfile: None }
    }
    /// Byte effettivi per PBKDF2 (password combinata con il keyfile, come VeraCrypt).
    fn bytes(&self) -> Zeroizing<Vec<u8>> {
        match &self.keyfile {
            Some(k) => apply_keyfiles(self.password.as_bytes(), &[k.as_slice()]),
            None => Zeroizing::new(self.password.as_bytes().to_vec()),
        }
    }
}

fn open_header_with(dev: &mut RawDevice, s: &VolSecret, p: &Params) -> Result<VolumeHeader> {
    let raw = read_header(dev, 0)?;
    VolumeHeader::decrypt_alg(&raw, &s.bytes(), p.algorithm, p.iterations()).context(m!("err.wrong_password"))
}

/// Scrive header principale e di backup (salt distinti) con i parametri del volume.
fn write_headers_with(dev: &mut RawDevice, header: &VolumeHeader, s: &VolSecret, p: &Params) -> Result<()> {
    let pw = s.bytes();
    let primary = header.encrypt_alg(&pw, p.algorithm, p.iterations(), &mut OsRng);
    let backup = header.encrypt_alg(&pw, p.algorithm, p.iterations(), &mut OsRng);
    dev.write_region(0, &primary)?;
    dev.write_region(header.backup_header_offset(), &backup)?;
    dev.sync()
}

#[cfg(test)]
fn open_header(dev: &mut RawDevice, password: &str) -> Result<VolumeHeader> {
    open_header_with(dev, &VolSecret::plain(password), &Params::STANDARD)
}
#[cfg(test)]
fn write_headers(dev: &mut RawDevice, header: &VolumeHeader, password: &str) -> Result<()> {
    write_headers_with(dev, header, &VolSecret::plain(password), &Params::STANDARD)
}

fn keyfile_name(vid: &uuid::Uuid) -> String {
    format!("kf-{}", vid.simple())
}

/// Segnaposto: l'utente ha esportato una copia del keyfile (uso personale).
pub fn exported_marker(vid: &uuid::Uuid) -> String {
    format!("kfx-{}", vid.simple())
}

/// Opzioni VeraCrypt; il keyfile viene scritto in un file temporaneo protetto finché serve.
fn vc_opts(p: &Params, s: &VolSecret, readonly: bool) -> Result<(veracrypt::VolOpts, Option<crate::secstore::TempSecret>)> {
    let tmp = match &s.keyfile {
        Some(k) => Some(crate::secstore::temp_file(k)?),
        None => None,
    };
    Ok((
        veracrypt::VolOpts {
            encryption: p.algorithm.veracrypt_name().into(),
            pim: p.pim,
            keyfile: tmp.as_ref().map(|t| t.0.to_string_lossy().into_owned()),
            readonly,
        },
        tmp,
    ))
}

/// Aziendale: chiave sigillata per il server (l'interfaccia non la vede mai).
/// Personale: chiave in chiaro per l'utente, che la custodisce.
fn seal_key(cfg: Option<&Config>, key: &RecoveryKey, slot: &Slot, t: &Target) -> Result<KeyEscrowResult> {
    let (sealed, personal_key) = match cfg {
        Some(cfg) => {
            let pk = parse_public_key(&cfg.server_public_key)?;
            let secret = EscrowSecret {
                version: 1,
                volume_id: slot.volume_id,
                recovery_key: key.formatted(),
                created_unix: slot.created_unix,
            };
            (seal(&secret, &pk)?, None)
        }
        None => (String::new(), Some(key.formatted())),
    };
    Ok(KeyEscrowResult {
        volume_id: slot.volume_id,
        created_unix: slot.created_unix,
        sealed,
        device_label: t.display_name(),
        device_model: t.model.clone(),
        device_serial: t.serial.clone(),
        device_size: t.size,
        personal_key,
        escrowed: false,
        escrow_error: String::new(),
        profile: slot.profile,
        auto_unlock: false,
        keyfile: slot.params.keyfile,
        fido_cleared: 0,
        kit: false,
        kit_error: String::new(),
    })
}

/// Aziendale: deposito immediato presso il server (con coda se non raggiungibile).
fn deposit(cfg: Option<&Config>, mut r: KeyEscrowResult) -> KeyEscrowResult {
    if let Some(c) = cfg {
        let (ok, err) = crate::company::deposit(c, &r);
        r.escrowed = ok;
        r.escrow_error = err;
    }
    r
}

/// Crea una nuova chiave di ripristino, la scrive nello slot e la verifica.
fn install_recovery(dev: &mut RawDevice, header: &VolumeHeader, volume_id: uuid::Uuid, profile: Profile, params: Params) -> Result<(RecoveryKey, Slot)> {
    let m = make_recovery_material(header, volume_id, crate::util::now_unix(), profile, params);
    dev.write_region(SLOT_OFFSET, &m.slot.to_bytes())?;
    dev.sync()?;
    let check = read_slot(dev)?.context(m!("err.slot_verify"))?;
    if check.open_with_recovery_key(&m.key).is_none() {
        bail!(m!("err.recovery_verify"));
    }
    Ok((m.key.clone(), m.slot.clone()))
}

/// Blocco organizzazione (unità aziendali): sigillato per il server, con password e keyfile
/// solo se servono allo sblocco automatico / al profilo Massimo.
fn write_org(dev: &mut RawDevice, cfg: &Config, vid: uuid::Uuid, s: &VolSecret, auto: bool) -> Result<()> {
    let pk = parse_public_key(&cfg.server_public_key)?;
    let secret = OrgSecret {
        version: 1,
        volume_id: vid,
        organization: cfg.organization.clone(),
        password: auto.then(|| s.password.to_string()),
        keyfile: s.keyfile.as_ref().map(|k| B64.encode(k.as_slice())),
    };
    let b = OrgBlock::seal(&secret, &pk).map_err(|e| anyhow::anyhow!("{e}"))?;
    dev.write_region(ORG_OFFSET, &b.to_bytes())?;
    dev.sync()
}

/// Sblocco automatico con password scelta dall'utente? Sì se il criterio aziendale consente
/// l'apertura fuori dall'azienda (kit di apertura): in azienda l'unità si apre da sola, altrove
/// con la password. Altrimenti la password è casuale e l'utente non la conosce.
fn auto_user_password() -> bool {
    let e = crate::config::effective_policy();
    e.locked && e.policy.open_kit
}

/// Profilo e sblocco automatico in vigore per le nuove unità.
fn encryption_choice(cfg: Option<&Config>) -> (Profile, bool, u32) {
    let e = crate::config::effective_policy();
    let auto = cfg.is_some_and(|c| c.is_v2()) && e.policy.auto_unlock;
    (e.policy.encryption_profile, auto, e.policy.unlock_cache_days)
}

/// L'unità è dell'organizzazione? (server, poi cache; in caso di dubbio: no).
fn company_status(cfg: Option<&Config>, vid: uuid::Uuid, org: Option<&OrgBlock>) -> Option<crate::company::Resolution> {
    let cfg = cfg?;
    if !crate::role::load().is_some_and(|r| r.is_enterprise()) {
        return None;
    }
    crate::company::resolve(cfg, vid, org).ok()
}

/// Criterio «scrittura solo sulle unità aziendali» attivo su questa postazione?
fn company_only() -> bool {
    let e = crate::config::effective_policy();
    e.locked && e.policy.company_usb_only
}

/// Keyfile del volume: quello scelto dall'utente, quello custodito dalla postazione o quello
/// restituito dal server (unità aziendali).
fn find_keyfile(vid: &uuid::Uuid, provided: Option<&str>, res: Option<&crate::company::Resolution>) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if let Some(b) = provided.filter(|b| !b.is_empty()) {
        let k = B64.decode(b).map_err(|_| anyhow::anyhow!(m!("err.keyfile_invalid")))?;
        if k.is_empty() {
            bail!(m!("err.keyfile_invalid"));
        }
        return Ok(Some(Zeroizing::new(k.into_iter().take(kripta_core::profile::KEYFILE_MAX_READ).collect())));
    }
    if let Some(k) = crate::secstore::get(&keyfile_name(vid)) {
        return Ok(Some(k));
    }
    Ok(res.and_then(|r| r.keyfile.clone()))
}

fn unmount_all(t: &Target) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let _ = t;
        let out = crate::util::command("/usr/sbin/diskutil").args(["unmountDisk", "force", &t.disk_path]).output()?;
        if !out.status.success() {
            bail!(m!("err.dismount_busy"));
        }
    }
    #[cfg(target_os = "linux")]
    {
        for m in &t.mount_points {
            let out = crate::util::command("umount").arg(m).output()?;
            if !out.status.success() {
                bail!(m!("err.dismount_busy_at", m));
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = t; // il volume viene bloccato e smontato all'apertura raw
    }
    Ok(())
}

/// Riempie [from, to) con dati pseudo-casuali crittograficamente sicuri.
fn wipe(dev: &mut RawDevice, from: u64, to: u64, emit: Emit, pct_from: f64, pct_to: f64) -> Result<()> {
    wipe_cancellable(dev, from, to, emit, pct_from, pct_to, &AtomicU8::new(CANCEL_NONE)).map(|_| ())
}

/// Come `wipe`, ma si ferma se l'interfaccia lo chiede: `Ok(false)` = interrotta
/// («salta», si prosegue), errore = operazione annullata.
fn wipe_cancellable(dev: &mut RawDevice, from: u64, to: u64, emit: Emit, pct_from: f64, pct_to: f64, cancel: &AtomicU8) -> Result<bool> {
    const CHUNK: usize = 4 * 1024 * 1024;
    let mut rng = rand_chacha::ChaCha20Rng::from_rng(OsRng)?;
    let mut buf = vec![0u8; CHUNK];
    let total = to - from;
    let mut done = 0u64;
    let start = Instant::now();
    let mut last = Instant::now();
    while done < total {
        match cancel.load(Ordering::SeqCst) {
            CANCEL_SKIP => {
                dev.sync()?;
                return Ok(false);
            }
            CANCEL_ABORT => {
                let _ = dev.sync();
                bail!(m!("err.wipe_aborted"));
            }
            _ => {}
        }
        let n = ((total - done) as usize).min(CHUNK);
        rng.fill_bytes(&mut buf[..n]);
        dev.write_all_at(from + done, &buf[..n])?;
        done += n as u64;
        if last.elapsed().as_millis() >= 500 || done == total {
            last = Instant::now();
            let secs = start.elapsed().as_secs_f64().max(0.001);
            let speed = done as f64 / secs;
            let left = ((total - done) as f64 / speed.max(1.0)) as u64;
            let frac = done as f64 / total as f64;
            progress(
                emit,
                "wipe",
                pct_from + (pct_to - pct_from) * frac,
                m!("prog.speed", format!("{:.1}", speed / 1e6), left),
            );
        }
    }
    dev.sync()?;
    Ok(true)
}

/// `full_wipe`: scelta dell'utente (None = impostazione della configurazione aziendale, o rapida).
/// Kit di apertura: scarica l'archivio (prima di toccare il disco), poi divide il disco in
/// partizione del kit (FAT32) + area da cifrare. Restituisce il percorso dell'area da cifrare e
/// il lavoro da completare dopo la cifratura (partizione del kit, archivio).
fn prepare_kit(path: &str, emit: Emit) -> Result<(String, (String, std::path::PathBuf))> {
    use crate::kit;
    if !kit::allowed() {
        bail!(m!("err.kit_policy"));
    }
    let disk = devices::list()?
        .into_iter()
        .find(|d| d.path == path || d.targets.iter().any(|t| t.path == path))
        .with_context(|| m!("err.device_not_found", path))?;
    if !kit::eligible(&disk, path) {
        bail!(m!("err.kit_disk"));
    }
    progress(emit, "prepare", 1.0, m!("prog.kit_download", 0));
    let zip = kit::fetch(&|f| progress(emit, "prepare", 1.0 + f, m!("prog.kit_download", (f * 100.0) as u32)))?;
    let _writes = crate::protect::allow_kripta_writes();
    let parts = vec![
        crate::partition::PartSpec { label: kit::KIT_LABEL.into(), size: kit::KIT_SIZE, filesystem: "fat32".into(), encrypt: false },
        crate::partition::PartSpec { label: kit::DATA_LABEL.into(), size: 0, filesystem: "exfat".into(), encrypt: true },
    ];
    let scaled = |ev: Event| {
        if let Event::Progress { pct, detail, .. } = ev {
            progress(emit, "prepare", 2.0 + pct * 0.01, detail);
        }
    };
    let mut targets = crate::partition::execute(&disk.path, disk.size, "gpt", &parts, &scaled)?;
    if targets.len() < 2 {
        bail!(m!("err.kit_partition"));
    }
    targets.sort_by_key(|t| t.size);
    let data = targets.last().map(|t| t.path.clone()).unwrap_or_default();
    Ok((data, (targets[0].path.clone(), zip)))
}

fn encrypt(path: &str, password: &str, full_wipe: Option<bool>, kit: bool, label: &str, emit: Emit, cancel: &AtomicU8) -> Result<KeyEscrowResult> {
    // Tutte le verifiche prima di toccare il disco.
    let cfg = mode_config()?;
    let (profile, auto, cache_days) = encryption_choice(cfg.as_ref());
    let params = profile.params();
    let secret = VolSecret {
        password: if auto && !auto_user_password() {
            kripta_core::profile::generate_volume_password()
        } else {
            validate_password(password).map_err(|e| anyhow::anyhow!(e))?;
            Zeroizing::new(password.to_string())
        },
        keyfile: params.keyfile.then(kripta_core::profile::generate_keyfile),
    };
    if let Some(c) = &cfg {
        parse_public_key(&c.server_public_key)?;
        // Il server deve essere raggiungibile (e la postazione registrata) PRIMA di modificare il disco.
        crate::company::ensure_enrolled(c)
            .map_err(|err| anyhow::anyhow!(m!("err.server_unreachable_encrypt", crate::i18n::marker_text(&format!("{err:#}")))))?;
    }
    let full_wipe = full_wipe.unwrap_or_else(|| cfg.as_ref().is_some_and(|c| c.full_wipe));
    let vc = vc_path(cfg.as_ref())?;
    let (path, kit_job) = if kit {
        let (p, job) = prepare_kit(path, emit)?;
        (p, Some(job))
    } else {
        (path.to_string(), None)
    };
    let t = devices::find_target(&path)?;
    if t.time_machine {
        bail!(m!("err.time_machine"));
    }
    if t.size < 16 * 1024 * 1024 {
        bail!(m!("err.too_small"));
    }
    let host_size = t.size / 4096 * 4096;
    let _writes = crate::protect::allow_kripta_writes();

    progress(emit, "prepare", 1.0, m!("prog.prepare"));
    crate::rawio::check_access(&t.path)?;
    unmount_all(&t)?;

    {
        let mut dev = RawDevice::open(&t.path, true)?;
        let completed = full_wipe && wipe_cancellable(&mut dev, 0, host_size, emit, 2.0, 90.0, cancel)?;
        if full_wipe && !completed {
            // Cancellazione sicura interrotta: si prosegue come in modalità rapida.
            progress(emit, "wipe", 90.0, m!("prog.wipe_skipped"));
        }
        if !completed {
            // Anche in modalità rapida le aree header (incluse quelle del volume
            // nascosto) devono contenere dati casuali.
            wipe(&mut dev, 0, HEADER_GROUP_SIZE, emit, 2.0, 45.0)?;
            wipe(&mut dev, host_size - HEADER_GROUP_SIZE, host_size, emit, 45.0, 90.0)?;
        }
    }

    progress(emit, "create", 91.0, m!("prog.create"));
    let (opts, _kf_tmp) = vc_opts(&params, &secret, false)?;
    #[cfg(unix)]
    {
        let _ = host_size;
        veracrypt::create(&vc, &t.path, &secret.password, &opts)?;
        // Nome dell'unità: un errore qui non deve far perdere la cifratura appena completata.
        if let Err(e) = veracrypt::set_label(&vc, &t.path, &secret.password, &opts, label) {
            eprintln!("{}: nome dell'unità non impostato: {e:#}", t.path);
        }
    }
    #[cfg(windows)]
    {
        let header = VolumeHeader::new_normal(host_size, t.sector_size.max(512), &mut OsRng)?;
        {
            let mut dev = RawDevice::open(&t.path, true)?;
            write_headers_with(&mut dev, &header, &secret, &params)?;
        }
        progress(emit, "format", 94.0, m!("prog.format"));
        let root = veracrypt::mount(&vc, &t.path, &secret.password, &opts)?;
        let fmt = veracrypt::format_exfat(&root, label);
        let _ = veracrypt::dismount(&vc, &root);
        fmt?;
    }

    progress(emit, "recovery", 97.0, m!("prog.recovery"));
    let mut dev = RawDevice::open(&t.path, true)?;
    let header = open_header_with(&mut dev, &secret, &params).context(m!("err.volume_verify"))?;
    if header.hidden_volume_size() != 0 || header.encrypted_area_start() != HEADER_GROUP_SIZE {
        bail!(m!("err.volume_params"));
    }
    let volume_id = uuid::Uuid::new_v4();
    let (key, slot) = install_recovery(&mut dev, &header, volume_id, profile, params)?;
    if let Some(k) = &secret.keyfile {
        crate::secstore::put(&keyfile_name(&volume_id), k)?;
    }
    if let Some(c) = &cfg {
        write_org(&mut dev, c, volume_id, &secret, auto)?;
        crate::company::remember(&volume_id, auto.then_some(secret.password.as_str()), secret.keyfile.as_deref().map(|k| k.as_slice()), cache_days);
    }
    drop(dev);
    // Tipo di partizione che nessun sistema monta da solo: niente proposta di formattazione.
    crate::hidepart::hide_quietly(&t);
    let mut res = seal_key(cfg.as_ref(), &key, &slot, &t)?;
    res.auto_unlock = auto;
    if let Some((kit_path, zip)) = &kit_job {
        // La cifratura è riuscita: un errore del kit non deve far perdere la chiave di ripristino.
        progress(emit, "recovery", 98.0, m!("prog.kit_write"));
        match crate::kit::populate(kit_path, zip) {
            Ok(()) => res.kit = true,
            Err(e) => res.kit_error = format!("{e:#}"),
        }
    }
    progress(emit, "escrow", 99.0, m!("prog.recovery_done"));
    Ok(deposit(cfg.as_ref(), res))
}

fn probe(path: &str) -> Result<ProbeResult> {
    let t = devices::find_target(path)?;
    let mut dev = RawDevice::open(&t.path, false)?;
    let Some(slot) = read_slot(&mut dev)? else {
        return Ok(ProbeResult {
            kripta: false,
            volume_id: None,
            profile: Profile::Standard,
            keyfile: false,
            keyfile_local: false,
            company: false,
            auto_unlock: false,
            fido_keys: vec![],
            fido_allowed: fido_allowed(),
        });
    };
    let org = read_org(&mut dev)?;
    let fido_keys = read_fido(&mut dev)?
        .map(|b| b.entries.iter().map(|e| FidoKeySummary { id: e.id.clone(), label: e.label.clone(), created_unix: e.created_unix }).collect())
        .unwrap_or_default();
    let company = match (Config::load().ok(), &org) {
        (Some(c), Some(o)) if crate::role::load().is_some_and(|r| r.is_enterprise()) => {
            parse_public_key(&c.server_public_key).map(|pk| o.belongs_to(&pk)).unwrap_or(false)
        }
        _ => false,
    };
    Ok(ProbeResult {
        kripta: true,
        volume_id: Some(slot.volume_id),
        profile: slot.profile,
        keyfile: slot.params.keyfile,
        keyfile_local: slot.params.keyfile && crate::secstore::get(&keyfile_name(&slot.volume_id)).is_some(),
        company,
        auto_unlock: company && org.is_some_and(|o| o.auto_unlock),
        fido_keys,
        fido_allowed: fido_allowed(),
    })
}

fn mount_point_for(volume_id: &uuid::Uuid, uid: u32) -> String {
    let short = &volume_id.simple().to_string()[..8];
    #[cfg(target_os = "macos")]
    {
        let _ = uid;
        format!("/Volumes/Kripta-{short}")
    }
    #[cfg(target_os = "linux")]
    {
        let user = unsafe {
            let pw = libc::getpwuid(uid);
            if pw.is_null() {
                String::new()
            } else {
                std::ffi::CStr::from_ptr((*pw).pw_name).to_string_lossy().into_owned()
            }
        };
        if user.is_empty() {
            format!("/media/Kripta-{short}")
        } else {
            format!("/media/{user}/Kripta-{short}")
        }
    }
    #[cfg(windows)]
    {
        let _ = (short, uid);
        String::new()
    }
}

fn do_mount(vc: &std::path::PathBuf, t: &Target, vid: &uuid::Uuid, s: &VolSecret, p: &Params, readonly: bool, uid: u32, gid: u32) -> Result<String> {
    let (opts, _tmp) = vc_opts(p, s, readonly)?;
    #[cfg(unix)]
    let mp = veracrypt::mount(vc, &t.path, &s.password, &mount_point_for(vid, uid), uid, gid, &opts)?;
    #[cfg(windows)]
    let mp = {
        let _ = (uid, gid, mount_point_for(vid, uid));
        // Il criterio «solo unità aziendali» blocca la scrittura su tutte le unità rimovibili:
        // per le unità aziendali viene sospeso solo durante il montaggio.
        let _w = (!readonly).then(crate::protect::allow_kripta_writes);
        veracrypt::mount(vc, &t.path, &s.password, &opts)?
    };
    Ok(mp)
}

fn unlock(path: &str, password: &str, keyfile: Option<&str>, uid: u32, gid: u32) -> Result<UnlockResult> {
    let cfg = Config::load().ok();
    let vc = veracrypt::locate(cfg.as_ref().map(|c| c.veracrypt_path.as_str()).unwrap_or("")).context(m!("err.vc_missing"))?;
    let t = devices::find_target(path)?;
    let (slot, org) = {
        let mut dev = RawDevice::open(&t.path, false)?;
        (require_kripta(&mut dev)?, read_org(&mut dev)?)
    };
    let vid = slot.volume_id;
    // Postazione aziendale: riconoscimento dell'unità (e keyfile per il profilo Massimo).
    let res = company_status(cfg.as_ref(), vid, org.as_ref());
    let kf = if slot.params.keyfile {
        Some(find_keyfile(&vid, keyfile, res.as_ref())?.context(m!("err.keyfile_needed"))?)
    } else {
        None
    };
    let secret = VolSecret { password: Zeroizing::new(password.to_string()), keyfile: kf };
    {
        // Verifica rapida della password prima di invocare VeraCrypt.
        let mut dev = RawDevice::open(&t.path, false)?;
        open_header_with(&mut dev, &secret, &slot.params)?;
    }
    let readonly = company_only() && !res.as_ref().is_some_and(|r| r.company);
    if !readonly {
        crate::hidepart::hide_quietly(&t);
    }
    let mp = do_mount(&vc, &t, &vid, &secret, &slot.params, readonly, uid, gid)?;
    Ok(UnlockResult { volume_id: vid, mount_point: mp, readonly, auto: String::new() })
}

/// Sblocco automatico delle unità aziendali (nessuna password: la fornisce il server o la cache).
fn auto_unlock(path: &str, uid: u32, gid: u32) -> Result<UnlockResult> {
    if !crate::role::load().is_some_and(|r| r.is_enterprise()) {
        bail!(m!("err.auto_unlock_unavailable"));
    }
    let cfg = Config::load()?;
    let vc = vc_path(Some(&cfg))?;
    let t = devices::find_target(path)?;
    let (slot, org) = {
        let mut dev = RawDevice::open(&t.path, false)?;
        (require_kripta(&mut dev)?, read_org(&mut dev)?)
    };
    let pk = parse_public_key(&cfg.server_public_key)?;
    let org = org.filter(|o| o.auto_unlock && o.belongs_to(&pk)).context(m!("err.auto_unlock_unavailable"))?;
    let vid = slot.volume_id;
    let res = crate::company::resolve(&cfg, vid, Some(&org))?;
    if !res.company {
        bail!(m!("err.auto_unlock_unknown"));
    }
    let password = res.password.clone().context(m!("err.auto_unlock_unavailable"))?;
    let kf = if slot.params.keyfile { Some(find_keyfile(&vid, None, Some(&res))?.context(m!("err.keyfile_needed"))?) } else { None };
    let secret = VolSecret { password, keyfile: kf };
    {
        let mut dev = RawDevice::open(&t.path, false)?;
        open_header_with(&mut dev, &secret, &slot.params).context(m!("err.auto_unlock_mismatch"))?;
    }
    crate::hidepart::hide_quietly(&t);
    let mp = do_mount(&vc, &t, &vid, &secret, &slot.params, false, uid, gid)?;
    Ok(UnlockResult { volume_id: vid, mount_point: mp, readonly: false, auto: res.source.into() })
}

fn lock(path: &str, mount_point: &str) -> Result<()> {
    let cfg = Config::load().ok();
    let vc = veracrypt::locate(cfg.as_ref().map(|c| c.veracrypt_path.as_str()).unwrap_or(""))
        .context(m!("err.vc_missing"))?;
    let _ = path;
    veracrypt::dismount(&vc, mount_point)
}

fn recover(path: &str, recovery_key: &str, new_password: &str, emit: Emit) -> Result<KeyEscrowResult> {
    let cfg = mode_config()?;
    let key = RecoveryKey::parse(recovery_key).context(m!("err.recovery_format"))?;
    let t = devices::find_target(path)?;
    let _writes = crate::protect::allow_kripta_writes();
    let mut dev = RawDevice::open(&t.path, true)?;
    let slot = require_kripta(&mut dev)?;
    let org = read_org(&mut dev)?;
    let vid = slot.volume_id;
    let ours = match (&cfg, &org) {
        (Some(c), Some(o)) => o.belongs_to(&parse_public_key(&c.server_public_key)?),
        _ => false,
    };
    // Unità con sblocco automatico: nuova password casuale (l'utente non ne digita una), salvo
    // che il criterio consenta l'apertura fuori dall'azienda (password scelta dall'utente).
    let auto = ours && org.as_ref().is_some_and(|o| o.auto_unlock);
    let random_pw = auto && !auto_user_password();
    if !random_pw {
        validate_password(new_password).map_err(|e| anyhow::anyhow!(e))?;
    }
    progress(emit, "recover", 20.0, m!("prog.recovery_check"));
    let header = slot.open_with_recovery_key(&key).context(m!("err.recovery_wrong"))?;
    // Keyfile: quello custodito, quello del server oppure uno nuovo (il vecchio è andato perso).
    let mut keyfile = None;
    let mut new_keyfile = false;
    if slot.params.keyfile {
        let res = if ours { company_status(cfg.as_ref(), vid, org.as_ref()) } else { None };
        keyfile = find_keyfile(&vid, None, res.as_ref())?;
        if keyfile.is_none() {
            keyfile = Some(kripta_core::profile::generate_keyfile());
            new_keyfile = true;
        }
    }
    let secret = VolSecret {
        password: if random_pw { kripta_core::profile::generate_volume_password() } else { Zeroizing::new(new_password.to_string()) },
        keyfile,
    };
    progress(emit, "recover", 50.0, m!("prog.new_password"));
    write_headers_with(&mut dev, &header, &secret, &slot.params)?;
    open_header_with(&mut dev, &secret, &slot.params).context(m!("err.new_password_verify"))?;
    let fido_cleared = clear_fido(&mut dev)?;
    if let Some(k) = &secret.keyfile {
        crate::secstore::put(&keyfile_name(&vid), k)?;
    }
    if let (Some(c), true) = (&cfg, ours) {
        if auto || new_keyfile {
            write_org(&mut dev, c, vid, &secret, auto)?;
        }
        if auto {
            crate::company::remember(&vid, Some(secret.password.as_str()), secret.keyfile.as_deref().map(|k| k.as_slice()), encryption_choice(Some(c)).2);
        }
    }
    // La chiave comunicata dall'Help Desk è "bruciata": se ne genera una nuova.
    progress(emit, "recover", 80.0, m!("prog.new_recovery"));
    let (new_key, new_slot) = install_recovery(&mut dev, &header, vid, slot.profile, slot.params)?;
    let mut res = seal_key(cfg.as_ref(), &new_key, &new_slot, &t)?;
    res.auto_unlock = auto;
    res.keyfile = new_keyfile;
    res.fido_cleared = fido_cleared;
    Ok(deposit(cfg.as_ref(), res))
}

fn change_password(path: &str, old_password: &str, new_password: &str, keyfile: Option<&str>) -> Result<usize> {
    validate_password(new_password).map_err(|e| anyhow::anyhow!(e))?;
    let cfg = Config::load().ok();
    let t = devices::find_target(path)?;
    let _writes = crate::protect::allow_kripta_writes();
    let mut dev = RawDevice::open(&t.path, true)?;
    let slot = require_kripta(&mut dev)?;
    let org = read_org(&mut dev)?;
    // Sblocco automatico: la password si cambia solo se l'utente la conosce (criterio che consente
    // l'apertura fuori dall'azienda); il blocco dell'organizzazione viene aggiornato.
    let auto = org.as_ref().is_some_and(|o| o.auto_unlock);
    if auto && !auto_user_password() {
        bail!(m!("err.auto_unlock_no_password"));
    }
    let vid = slot.volume_id;
    let kf = if slot.params.keyfile {
        let res = company_status(cfg.as_ref(), vid, org.as_ref());
        Some(find_keyfile(&vid, keyfile, res.as_ref())?.context(m!("err.keyfile_needed"))?)
    } else {
        None
    };
    let old = VolSecret { password: Zeroizing::new(old_password.to_string()), keyfile: kf };
    let header = open_header_with(&mut dev, &old, &slot.params).context(m!("err.old_password_wrong"))?;
    let new = VolSecret { password: Zeroizing::new(new_password.to_string()), keyfile: old.keyfile.clone() };
    write_headers_with(&mut dev, &header, &new, &slot.params)?;
    open_header_with(&mut dev, &new, &slot.params).context(m!("err.new_password_verify"))?;
    if auto {
        if let Some(c) = cfg.as_ref().filter(|c| c.is_v2()) {
            let pk = parse_public_key(&c.server_public_key)?;
            if org.as_ref().is_some_and(|o| o.belongs_to(&pk)) {
                write_org(&mut dev, c, vid, &new, true)?;
                crate::company::remember(&vid, Some(new.password.as_str()), new.keyfile.as_deref().map(|k| k.as_slice()), encryption_choice(Some(c)).2);
            }
        }
    }
    clear_fido(&mut dev)
}

// ---------------------------------------------------------------- chiavette di sicurezza FIDO2

/// Registra la chiavetta collegata: verifica la password, crea la credenziale e vi cifra la password
/// (ed eventuale keyfile). Due conferme sulla chiavetta: creazione e calcolo del segreto.
fn fido_enroll(path: &str, password: &str, keyfile: Option<&str>, pin: Option<&str>, label: &str, emit: Emit, auth: &dyn crate::fido::Authenticator) -> Result<serde_json::Value> {
    if !fido_allowed() {
        bail!(m!("err.fido_policy"));
    }
    let cfg = Config::load().ok();
    let t = devices::find_target(path)?;
    let _writes = crate::protect::allow_kripta_writes();
    let mut dev = RawDevice::open(&t.path, true)?;
    let slot = require_kripta(&mut dev)?;
    let org = read_org(&mut dev)?;
    if org.as_ref().is_some_and(|o| o.auto_unlock) {
        bail!(m!("err.fido_auto_unlock"));
    }
    let vid = slot.volume_id;
    let kf = if slot.params.keyfile {
        let res = company_status(cfg.as_ref(), vid, org.as_ref());
        Some(find_keyfile(&vid, keyfile, res.as_ref())?.context(m!("err.keyfile_needed"))?)
    } else {
        None
    };
    let secret = VolSecret { password: Zeroizing::new(password.to_string()), keyfile: kf };
    let (entry, keys) = fido_enroll_on(&mut dev, &slot, &secret, pin, label, emit, auth)?;
    progress(emit, "fido", 100.0, m!("prog.fido_done"));
    Ok(serde_json::json!({ "id": entry.id, "label": entry.label, "keys": keys }))
}

/// Parte della registrazione che lavora sul dispositivo aperto (anche nei test).
fn fido_enroll_on(dev: &mut RawDevice, slot: &Slot, secret: &VolSecret, pin: Option<&str>, label: &str, emit: Emit, auth: &dyn crate::fido::Authenticator) -> Result<(kripta_core::fidoblock::FidoEntry, usize)> {
    let vid = slot.volume_id;
    open_header_with(dev, secret, &slot.params)?;
    let mut blk = read_fido(dev)?.unwrap_or_default();
    if blk.entries.len() >= kripta_core::fidoblock::MAX_KEYS {
        bail!(m!("err.fido_full"));
    }
    let salt = blk.salt_bytes().map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let info = auth.info().clone();
    progress(emit, "fido", 10.0, m!("prog.fido_touch"));
    let cred = auth.register(vid.as_bytes(), &format!("Kripta {}", &vid.simple().to_string()[..8]), pin)?;
    progress(emit, "fido", 55.0, m!("prog.fido_touch_again"));
    let (used, out) = auth.derive(std::slice::from_ref(&cred), &salt, pin)?;
    if used != cred {
        bail!(m!("err.fido_unknown_key"));
    }
    let fs = FidoSecret { password: secret.password.to_string(), keyfile: secret.keyfile.as_ref().map(|k| B64.encode(k.as_slice())) };
    let label = if label.trim().is_empty() { info.product.clone() } else { label.to_string() };
    let entry = blk.add(&vid, &cred, &out, &label, crate::util::now_unix(), &fs).map_err(|e| anyhow::anyhow!(e.to_string()))?.clone();
    write_fido(dev, &blk)?;
    // Verifica: il blocco riletto si apre con lo stesso segreto.
    let check = read_fido(dev)?.context(m!("err.fido_block"))?;
    check.open(&vid, &cred, &out).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    Ok((entry, check.entries.len()))
}

/// Segreto del volume aperto con la chiavetta, verificato sul header (anche nei test).
fn fido_secret_on(dev: &mut RawDevice, slot: &Slot, pin: Option<&str>, emit: Emit, auth: &dyn crate::fido::Authenticator) -> Result<VolSecret> {
    let blk = read_fido(dev)?.filter(|b| !b.entries.is_empty()).context(m!("err.fido_not_enrolled"))?;
    let salt = blk.salt_bytes().map_err(|e| anyhow::anyhow!(e.to_string()))?;
    progress(emit, "fido", 20.0, m!("prog.fido_touch"));
    let (used, out) = auth.derive(&blk.credentials(), &salt, pin)?;
    let fs = blk.open(&slot.volume_id, &used, &out).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let kf = match &fs.keyfile {
        Some(k) => Some(Zeroizing::new(B64.decode(k).map_err(|_| anyhow::anyhow!(m!("err.fido_block")))?)),
        None => None,
    };
    let secret = VolSecret { password: Zeroizing::new(fs.password.clone()), keyfile: kf };
    open_header_with(dev, &secret, &slot.params).context(m!("err.fido_stale"))?;
    Ok(secret)
}

fn fido_unlock(path: &str, pin: Option<&str>, uid: u32, gid: u32, emit: Emit, auth: &dyn crate::fido::Authenticator) -> Result<UnlockResult> {
    if !fido_allowed() {
        bail!(m!("err.fido_policy"));
    }
    let cfg = Config::load().ok();
    let vc = veracrypt::locate(cfg.as_ref().map(|c| c.veracrypt_path.as_str()).unwrap_or("")).context(m!("err.vc_missing"))?;
    let t = devices::find_target(path)?;
    let (slot, org, secret) = {
        let mut dev = RawDevice::open(&t.path, false)?;
        let slot = require_kripta(&mut dev)?;
        let org = read_org(&mut dev)?;
        let secret = fido_secret_on(&mut dev, &slot, pin, emit, auth)?;
        (slot, org, secret)
    };
    let vid = slot.volume_id;
    let res = company_status(cfg.as_ref(), vid, org.as_ref());
    let readonly = company_only() && !res.as_ref().is_some_and(|r| r.company);
    progress(emit, "fido", 70.0, m!("prog.fido_mount"));
    if !readonly {
        crate::hidepart::hide_quietly(&t);
    }
    let mp = do_mount(&vc, &t, &vid, &secret, &slot.params, readonly, uid, gid)?;
    Ok(UnlockResult { volume_id: vid, mount_point: mp, readonly, auto: "fido".into() })
}

fn fido_remove(path: &str, id: &str) -> Result<()> {
    let t = devices::find_target(path)?;
    let _writes = crate::protect::allow_kripta_writes();
    let mut dev = RawDevice::open(&t.path, true)?;
    require_kripta(&mut dev)?;
    let mut blk = read_fido(&mut dev)?.context(m!("err.fido_not_enrolled"))?;
    if !blk.remove(id) {
        bail!(m!("err.fido_not_enrolled"));
    }
    write_fido(&mut dev, &blk)
}

/// Chiavette collegate: con una sola chiavetta anche PIN/impronta/hmac-secret.
fn fido_devices() -> serde_json::Value {
    let list = crate::fido::list();
    let detail = if list.len() == 1 { crate::fido::open().ok().map(|a| a.info().clone()) } else { None };
    serde_json::json!({ "count": list.len(), "keys": list, "detail": detail, "allowed": fido_allowed() })
}

/// Disinstallazione richiesta dalle Impostazioni: controlli ripetuti qui (processo privilegiato).
fn uninstall(delete_server_data: bool) -> Result<serde_json::Value> {
    let c = crate::uninstall::check();
    if c.blocked() {
        bail!(m!("err.uninstall_blocked"));
    }
    if c.server_data && !delete_server_data {
        bail!(m!("err.uninstall_server"));
    }
    crate::uninstall::spawn_detached(delete_server_data)?;
    Ok(serde_json::json!({ "started": true }))
}

/// Uso personale: copia del keyfile custodito da questa postazione.
fn export_keyfile(volume_id: &str) -> Result<serde_json::Value> {
    if !crate::role::load().is_some_and(|r| r.is_personal()) {
        bail!(m!("err.role_locked"));
    }
    let vid: uuid::Uuid = volume_id.parse().context(m!("err.keyfile_missing"))?;
    let k = crate::secstore::get(&keyfile_name(&vid)).context(m!("err.keyfile_missing"))?;
    // Copia consegnata all'utente: la disinstallazione non deve più fermarsi per questo keyfile.
    let _ = crate::secstore::put(&exported_marker(&vid), b"1");
    Ok(serde_json::json!({ "keyfile": B64.encode(k.as_slice()) }))
}

#[cfg(test)]
mod tests {
    //! Flusso completo su un "dispositivo" (file temporaneo, oppure un vero
    //! dispositivo a blocchi indicato in KRIPTA_TEST_DEVICE, es. un RAM disk).
    use super::*;

    fn device() -> (String, u64, Option<std::path::PathBuf>) {
        if let (Ok(p), Ok(sz)) = (std::env::var("KRIPTA_TEST_DEVICE"), std::env::var("KRIPTA_TEST_DEVICE_SIZE")) {
            return (p, sz.parse().unwrap(), None);
        }
        let f = std::env::temp_dir().join(format!("kripta-test-{}.img", uuid::Uuid::new_v4().simple()));
        let size = 24 * 1024 * 1024u64;
        std::fs::File::create(&f).unwrap().set_len(size).unwrap();
        (f.to_string_lossy().into_owned(), size, Some(f))
    }

    #[test]
    fn fido_enroll_unlock_on_device() {
        use crate::fido::soft::Soft;
        let (path, size, cleanup) = device();
        let quiet: &dyn Fn(Event) = &|_| {};
        let pw = "Password-Chiavetta-1";
        {
            let mut dev = RawDevice::open(&path, true).unwrap();
            wipe(&mut dev, 0, size, quiet, 0.0, 100.0).unwrap();
            // Come Massimo (cascata + keyfile) ma con PIM basso: il test resta veloce anche in debug.
            let p = Params { pim: 1, ..Profile::Massimo.params() };
            let header = VolumeHeader::new_normal(size, 512, &mut OsRng).unwrap();
            let secret = VolSecret { password: Zeroizing::new(pw.into()), keyfile: Some(kripta_core::profile::generate_keyfile()) };
            write_headers_with(&mut dev, &header, &secret, &p).unwrap();
            let id = uuid::Uuid::new_v4();
            let (key, slot) = install_recovery(&mut dev, &header, id, Profile::Massimo, p).unwrap();
            // Unità senza chiavette (dati casuali nella zona): nessun blocco.
            assert!(read_fido(&mut dev).unwrap().is_none());
            let pin_key = Soft::new(1, Some("123456"));
            let bio_key = Soft::new(2, None);
            let other = Soft::new(3, Some("0000"));
            assert!(fido_secret_on(&mut dev, &slot, Some("123456"), quiet, &pin_key).is_err());
            // Password sbagliata: registrazione rifiutata.
            let bad = VolSecret { password: Zeroizing::new("Password-Sbagliata-9".into()), keyfile: secret.keyfile.clone() };
            assert!(fido_enroll_on(&mut dev, &slot, &bad, Some("123456"), "x", quiet, &pin_key).is_err());
            // PIN mancante o errato.
            assert!(fido_enroll_on(&mut dev, &slot, &secret, None, "x", quiet, &pin_key).is_err());
            assert!(fido_enroll_on(&mut dev, &slot, &secret, Some("999"), "x", quiet, &pin_key).is_err());
            let (e1, n) = fido_enroll_on(&mut dev, &slot, &secret, Some("123456"), "Blu", quiet, &pin_key).unwrap();
            assert_eq!((e1.label.as_str(), n), ("Blu", 1));
            let (_, n) = fido_enroll_on(&mut dev, &slot, &secret, None, "", quiet, &bio_key).unwrap();
            assert_eq!(n, 2);
            // Ognuna delle due chiavette apre l'unità (password + keyfile del profilo Massimo).
            let s1 = fido_secret_on(&mut dev, &slot, Some("123456"), quiet, &pin_key).unwrap();
            assert_eq!(s1.password.as_str(), pw);
            assert_eq!(s1.keyfile.as_deref(), secret.keyfile.as_deref());
            assert!(fido_secret_on(&mut dev, &slot, None, quiet, &bio_key).is_ok());
            assert!(fido_secret_on(&mut dev, &slot, Some("1"), quiet, &pin_key).is_err());
            // Chiavetta non registrata: rifiutata.
            assert!(fido_secret_on(&mut dev, &slot, Some("0000"), quiet, &other).is_err());
            // La password resta valida (la chiavetta è un'alternativa).
            assert!(open_header_with(&mut dev, &secret, &p).is_ok());
            // Cambio password: le chiavette custodiscono quella vecchia → rimosse.
            let new = VolSecret { password: Zeroizing::new("Password-Nuova-22".into()), keyfile: secret.keyfile.clone() };
            write_headers_with(&mut dev, &header, &new, &p).unwrap();
            assert!(fido_secret_on(&mut dev, &slot, None, quiet, &bio_key).is_err());
            assert_eq!(clear_fido(&mut dev).unwrap(), 2);
            assert!(read_fido(&mut dev).unwrap().is_none());
            assert_eq!(clear_fido(&mut dev).unwrap(), 0);
            // Lo slot di ripristino non è stato toccato.
            assert!(require_kripta(&mut dev).unwrap().open_with_recovery_key(&key).is_some());
            assert!(read_org(&mut dev).unwrap().is_none());
        }
        if let Some(f) = cleanup {
            let _ = std::fs::remove_file(f);
        }
    }

    #[test]
    fn wipe_can_be_interrupted() {
        let (path, size, cleanup) = device();
        let quiet: &dyn Fn(Event) = &|_| {};
        {
            let mut dev = RawDevice::open(&path, true).unwrap();
            // Nessuna interruzione: completa.
            assert!(wipe_cancellable(&mut dev, 0, size.min(8 << 20), quiet, 0.0, 100.0, &AtomicU8::new(CANCEL_NONE)).unwrap());
            // «Salta»: si ferma senza errore.
            assert!(!wipe_cancellable(&mut dev, 0, size, quiet, 0.0, 100.0, &AtomicU8::new(CANCEL_SKIP)).unwrap());
            // «Annulla»: errore.
            assert!(wipe_cancellable(&mut dev, 0, size, quiet, 0.0, 100.0, &AtomicU8::new(CANCEL_ABORT)).is_err());
            // Richiesta arrivata durante l'esecuzione (dall'avanzamento, come fa l'interfaccia).
            let flag = AtomicU8::new(CANCEL_NONE);
            let set: &dyn Fn(Event) = &|_| flag.store(CANCEL_SKIP, Ordering::SeqCst);
            let big = size.min(64 << 20);
            let _ = wipe_cancellable(&mut dev, 0, big, set, 0.0, 100.0, &flag).unwrap();
        }
        assert_eq!(cancel_code("skip\n"), Some(CANCEL_SKIP));
        assert_eq!(cancel_code("abort"), Some(CANCEL_ABORT));
        assert_eq!(cancel_code("altro"), None);
        assert_eq!(cancel_word(CANCEL_ABORT), Some("abort"));
        if let Some(f) = cleanup {
            let _ = std::fs::remove_file(f);
        }
    }

    #[test]
    fn full_lifecycle_on_device() {
        let (path, size, cleanup) = device();
        let quiet: &dyn Fn(Event) = &|_| {};
        let pw = "Password-Iniziale-1";
        {
            let mut dev = RawDevice::open(&path, true).unwrap();
            // Creazione stile Windows: riempimento casuale + header Kripta/VeraCrypt.
            wipe(&mut dev, 0, size, quiet, 0.0, 100.0).unwrap();
            let header = VolumeHeader::new_normal(size, 512, &mut OsRng).unwrap();
            write_headers(&mut dev, &header, pw).unwrap();
            let id = uuid::Uuid::new_v4();
            let (key, _slot) = install_recovery(&mut dev, &header, id, Profile::Standard, Params::STANDARD).unwrap();

            // Sblocco: header principale e di backup aprono con la password.
            let h = open_header(&mut dev, pw).unwrap();
            assert_eq!(h.volume_size(), size - 262_144);
            let bk = read_header(&mut dev, h.backup_header_offset()).unwrap();
            assert!(VolumeHeader::decrypt(&bk, pw.as_bytes(), kripta_core::vcheader::VERACRYPT_SHA512_ITERATIONS).is_some());
            assert!(open_header(&mut dev, "Password-Sbagliata-1").is_err());

            // Riconoscimento senza password.
            assert_eq!(require_kripta(&mut dev).unwrap().volume_id, id);

            // Recupero con la chiave dell'Help Desk -> nuova password.
            let slot = require_kripta(&mut dev).unwrap();
            let parsed = RecoveryKey::parse(&key.formatted()).unwrap();
            let rh = slot.open_with_recovery_key(&parsed).unwrap();
            let pw2 = "Password-Recuperata-2";
            write_headers(&mut dev, &rh, pw2).unwrap();
            assert!(open_header(&mut dev, pw).is_err());
            let h2 = open_header(&mut dev, pw2).unwrap();
            // Le chiavi master non cambiano: i dati restano leggibili.
            assert_eq!(h2.descriptor_bytes(), h.descriptor_bytes());

            // Rotazione della chiave di ripristino: la vecchia non funziona più.
            let (new_key, _) = install_recovery(&mut dev, &h2, id, Profile::Standard, Params::STANDARD).unwrap();
            let s2 = require_kripta(&mut dev).unwrap();
            assert!(s2.open_with_recovery_key(&parsed).is_none());
            assert!(s2.open_with_recovery_key(&new_key).is_some());
            assert_eq!(s2.volume_id, id);
        }
        if let Some(f) = cleanup {
            let _ = std::fs::remove_file(f);
        }
    }

    /// Profilo Massimo (cascata, PIM 2000, keyfile) e blocco organizzazione con sblocco automatico:
    /// creazione stile Windows, apertura con keyfile, rifiuto senza, recupero con keyfile perso.
    #[test]
    fn massimo_profile_and_org_block() {
        let (path, size, cleanup) = device();
        let p = Profile::Massimo.params();
        let quiet: &dyn Fn(Event) = &|_| {};
        let mut dev = RawDevice::open(&path, true).unwrap();
        wipe(&mut dev, 0, HEADER_GROUP_SIZE, quiet, 0.0, 100.0).unwrap();
        let header = VolumeHeader::new_normal(size, 512, &mut OsRng).unwrap();
        let s = VolSecret { password: kripta_core::profile::generate_volume_password(), keyfile: Some(kripta_core::profile::generate_keyfile()) };
        write_headers_with(&mut dev, &header, &s, &p).unwrap();
        let id = uuid::Uuid::new_v4();
        let (key, _) = install_recovery(&mut dev, &header, id, Profile::Massimo, p).unwrap();
        let slot = require_kripta(&mut dev).unwrap();
        assert_eq!((slot.profile, slot.params), (Profile::Massimo, p));
        assert!(open_header_with(&mut dev, &s, &slot.params).is_ok());
        // Senza keyfile o con i parametri Standard non si apre.
        assert!(open_header_with(&mut dev, &VolSecret { password: s.password.clone(), keyfile: None }, &p).is_err());
        assert!(open_header_with(&mut dev, &s, &Params::STANDARD).is_err());
        // Blocco organizzazione: solo il server (chiave privata) recupera password e keyfile.
        let (sk, pk) = kripta_core::escrow::generate_keypair();
        let cfg: Config = toml::from_str(&format!("organization = \"ACME\"\nenrollment_token = \"t\"\nserver_public_key = \"{pk}\"\n")).unwrap();
        write_org(&mut dev, &cfg, id, &s, true).unwrap();
        let org = read_org(&mut dev).unwrap().unwrap();
        assert!(org.auto_unlock && org.belongs_to(&parse_public_key(&pk).unwrap()));
        let o = kripta_core::orgblock::open(&org.sealed_b64(), &kripta_core::escrow::parse_secret_key(&sk).unwrap()).unwrap();
        assert_eq!(o.volume_id, id);
        let back = VolSecret { password: Zeroizing::new(o.password.clone().unwrap()), keyfile: Some(Zeroizing::new(B64.decode(o.keyfile.as_ref().unwrap()).unwrap())) };
        assert!(open_header_with(&mut dev, &back, &p).is_ok());
        // Lo slot non è stato toccato dal blocco organizzazione.
        assert!(require_kripta(&mut dev).unwrap().open_with_recovery_key(&key).is_some());
        // Recupero con keyfile perso: header dalla chiave di ripristino + nuovo keyfile.
        let rh = require_kripta(&mut dev).unwrap().open_with_recovery_key(&key).unwrap();
        let s2 = VolSecret { password: Zeroizing::new("Password-Recuperata-9".into()), keyfile: Some(kripta_core::profile::generate_keyfile()) };
        write_headers_with(&mut dev, &rh, &s2, &p).unwrap();
        assert!(open_header_with(&mut dev, &s2, &p).is_ok());
        assert!(open_header_with(&mut dev, &s, &p).is_err());
        drop(dev);
        if let Some(f) = cleanup {
            let _ = std::fs::remove_file(f);
        }
    }
}

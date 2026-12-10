//! Riga di comando per l'Help Desk e per gli installer (eseguire come amministratore):
//!
//! ```text
//! kripta setup --status
//! kripta setup --inspect <file.kripta-config>
//! kripta setup --role client --mode enterprise --config <file.kripta-config> [--fingerprint "XXXX …"] [--yes]
//! kripta setup --role client --mode personal
//! kripta setup --role server --host <nome[,altro]> [--port 443] [--org nome] [--admin utente]
//!              [--db postgres|sqlserver --db-host H [--db-port P] --db-name N --db-user U [--db-tls require|verify|disable]]
//! kripta setup --reset
//! kripta service install-helper | uninstall-helper
//! kripta uninstall --check | --purge [--yes] [--force] [--delete-server-data] [--remove-app] [--remove-package]
//! kripta server <comando>            (comandi del server: init, serve, service, user-add, …)
//! kripta update [--check] | --install [--yes]   aggiornamento di Kripta (verificato con la firma dei rilasci)
//! kripta --version
//! ```
//!
//! Il file `.kripta-config` importato viene cancellato subito dopo l'importazione riuscita
//! (sovrascrittura e rimozione, senza cestino e senza conferma).

use anyhow::{bail, Context, Result};
use std::io::IsTerminal;
use std::path::PathBuf;

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn require_admin() -> Result<()> {
    if !crate::util::is_elevated() {
        #[cfg(windows)]
        bail!("eseguire da un prompt dei comandi come amministratore");
        #[cfg(not(windows))]
        bail!("eseguire come amministratore: sudo kripta setup …");
    }
    Ok(())
}

/// Su Windows l'app non ha una console: si collega a quella da cui è stata lanciata.
pub fn attach_console() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Console::{AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE};
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h.is_null() {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn norm_fp(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_uppercase()
}

fn print_status() {
    match crate::role::load() {
        None => println!("Ruolo: non configurato (verrà chiesto al primo avvio)"),
        Some(r) => {
            let what = match (r.role, r.mode) {
                (crate::role::Role::Server, _) => "Server",
                (_, Some(crate::role::Mode::Personal)) => "Client personale",
                _ => "Client aziendale",
            };
            println!("Ruolo: {what}");
        }
    }
    let info = crate::config::installed_info();
    if info.installed {
        println!("Organizzazione: {}", if info.organization.is_empty() { "—" } else { &info.organization });
        println!("Server: {}", info.server_url);
        if !info.server_cert_sha256.is_empty() {
            println!("Impronta certificato server: {}", info.server_cert_sha256);
        }
        if !info.device_id.is_empty() {
            println!("ID postazione: {}", info.device_id);
        }
    }
}

fn inspect(file: &PathBuf) -> Result<crate::config::PackageInfo> {
    let data = std::fs::read(file).with_context(|| format!("lettura {}", file.display()))?;
    let info = crate::config::inspect_package(&data).map_err(|e| anyhow::anyhow!(crate::i18n::render_cli(&format!("{e:#}"))))?;
    println!("Organizzazione:            {}", if info.organization.is_empty() { "—" } else { &info.organization });
    println!("Server:                    {}", info.server_url);
    if !info.server_cert_sha256.is_empty() {
        println!("Impronta certificato:      {}", info.server_cert_sha256);
    }
    println!("Impronta del firmatario:   {}", info.fingerprint);
    Ok(info)
}

fn import_enterprise(args: &[String]) -> Result<()> {
    require_admin()?;
    let file = PathBuf::from(opt(args, "--config").context("indicare --config <file.kripta-config>")?);
    let info = inspect(&file)?;
    let expected = opt(args, "--fingerprint").map(|f| norm_fp(&f)).filter(|f| !f.is_empty());
    if let Some(fp) = &expected {
        if *fp != norm_fp(&info.fingerprint) {
            bail!("l'impronta del firmatario non corrisponde a quella indicata: file NON importato");
        }
    } else if info.trust == "new" && !flag(args, "--yes") {
        if !std::io::stdin().is_terminal() {
            bail!("prima importazione: confermare l'impronta con --fingerprint \"…\" oppure --yes");
        }
        print!("Prima importazione su questo computer. L'impronta corrisponde a quella comunicata dall'Help Desk? [s/N] ");
        use std::io::Write;
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_lowercase().as_str(), "s" | "si" | "sì" | "y" | "yes") {
            bail!("importazione annullata");
        }
    }
    let data = std::fs::read(&file)?;
    crate::config::install_package(&data).map_err(|e| anyhow::anyhow!(crate::i18n::render_cli(&format!("{e:#}"))))?;
    println!("Configurazione aziendale installata.");
    match crate::util::secure_delete(&file) {
        Ok(()) => println!("Il file {} è stato cancellato.", file.display()),
        Err(e) => println!("ATTENZIONE: impossibile cancellare {} ({e}). Eliminarlo manualmente.", file.display()),
    }
    // Registrazione della postazione (se il server è raggiungibile; altrimenti al primo avvio).
    if let Ok(cfg) = crate::config::Config::load() {
        if cfg.is_v2() {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            match rt.block_on(crate::escrow_client::ensure_enrolled(&cfg)) {
                Ok(_) => println!("Postazione registrata presso il server."),
                Err(e) => println!("Registrazione rimandata al primo avvio di Kripta: {}", crate::i18n::render_cli(&format!("{e:#}"))),
            }
        }
    }
    Ok(())
}

/// `kripta setup --replace-config <file> --fingerprint "<impronta>" [--result-file <file>]`:
/// passaggio a un altro server Kripta (firmatario diverso). Solo amministratori: l'app lo avvia con la
/// richiesta della password di amministratore (macOS/Linux) o con la conferma UAC (Windows) e legge
/// l'esito da `--result-file` (JSON; gli errori restano marcatori da tradurre nell'interfaccia).
fn replace_config(args: &[String]) -> Result<()> {
    let result_file = opt(args, "--result-file").map(PathBuf::from);
    let r = (|| -> Result<serde_json::Value> {
        require_admin()?;
        let file = PathBuf::from(opt(args, "--replace-config").context("indicare --replace-config <file.kripta-config>")?);
        let fp = opt(args, "--fingerprint").context("indicare --fingerprint \"…\" (impronta del firmatario comunicata dall'Help Desk)")?;
        let meta = std::fs::metadata(&file)?;
        if meta.len() > kripta_core::provision::MAX_PACKAGE_BYTES as u64 {
            bail!(crate::m!("err.cfg_too_big"));
        }
        let data = std::fs::read(&file)?;
        let (info, backup) = crate::config::replace_package(&data, &fp)?;
        let deleted = crate::util::secure_delete(&file);
        let mut enrolled = Ok(());
        if let Ok(cfg) = crate::config::Config::load() {
            if cfg.is_v2() {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                enrolled = rt.block_on(crate::escrow_client::ensure_enrolled(&cfg)).map(|_| ());
            }
        }
        Ok(serde_json::json!({
            "ok": true,
            "organization": info.organization,
            "server_url": info.server_url,
            "backup": backup.display().to_string(),
            "deleted": deleted.is_ok(),
            "delete_error": deleted.err().map(|e| e.to_string()).unwrap_or_default(),
            "enrolled": enrolled.is_ok(),
            "enroll_error": enrolled.err().map(|e| format!("{e:#}")).unwrap_or_default(),
        }))
    })();
    let out = match &r {
        Ok(v) => v.clone(),
        Err(e) => serde_json::json!({ "ok": false, "error": format!("{e:#}") }),
    };
    if let Some(f) = &result_file {
        let _ = std::fs::write(f, serde_json::to_vec(&out).unwrap_or_default());
    }
    match r {
        Ok(v) => {
            println!("Passaggio al nuovo server completato: {} ({}).", v["organization"].as_str().unwrap_or(""), v["server_url"].as_str().unwrap_or(""));
            println!("Configurazione precedente conservata in {}", v["backup"].as_str().unwrap_or(""));
            if v["enrolled"].as_bool() == Some(true) {
                println!("Postazione registrata presso il nuovo server.");
            } else {
                println!("Registrazione rimandata: {}", crate::i18n::render_cli(v["enroll_error"].as_str().unwrap_or("")));
            }
            Ok(())
        }
        Err(e) => bail!(crate::i18n::render_cli(&format!("{e:#}"))),
    }
}

fn setup_server(args: &[String]) -> Result<()> {
    require_admin()?;
    let mut rest = args.to_vec();
    let storage = kripta_escrow::take_storage(&mut rest)?;
    let hosts: Vec<String> = opt(args, "--host").context("indicare --host <nome o indirizzo del server>")?.split(',').map(str::to_string).collect();
    let port: u16 = opt(args, "--port").map(|p| p.parse()).transpose().context("porta non valida")?.unwrap_or(443);
    let org = opt(args, "--org").unwrap_or_default();
    let admin = opt(args, "--admin").unwrap_or_else(|| "admin".into());
    let pw = match std::env::var("KRIPTA_ADMIN_PASSWORD") {
        Ok(p) => p,
        Err(_) => {
            let a = rpassword_prompt(&format!("Password per l'amministratore {admin} (min. 12 caratteri): "))?;
            let b = rpassword_prompt("Conferma password: ")?;
            if a != b {
                bail!("le password non coincidono");
            }
            a
        }
    };
    let v = crate::engine::setup_server(&hosts, port, &org, &admin, &pw, storage).map_err(|e| anyhow::anyhow!(crate::i18n::render_cli(&format!("{e:#}"))))?;
    println!("Kripta Server configurato e avviato come servizio di sistema.");
    println!("  Configurazione:        {}", v["config_path"].as_str().unwrap_or(""));
    println!("  Porta:                 {port}");
    println!("  Impronta certificato:  {}", v["fingerprint"].as_str().unwrap_or(""));
    println!("  Impronta firma config: {}", v["signing_fingerprint"].as_str().unwrap_or(""));
    println!("  Console:               https://{}:{port}/", hosts[0].trim());
    println!();
    println!("IMPORTANTE: copiare {} in un luogo sicuro e separato.", v["private_key_file"].as_str().unwrap_or(""));
    Ok(())
}

fn rpassword_prompt(p: &str) -> Result<String> {
    Ok(rpassword::prompt_password(p)?)
}

/// `kripta setup …`
pub fn setup(args: &[String]) -> Result<()> {
    if flag(args, "--status") || args.is_empty() {
        print_status();
        return Ok(());
    }
    if let Some(f) = opt(args, "--inspect") {
        inspect(&PathBuf::from(f))?;
        return Ok(());
    }
    if opt(args, "--replace-config").is_some() {
        return replace_config(args);
    }
    if flag(args, "--reset") {
        require_admin()?;
        crate::role::reset()?;
        println!("Ruolo dimenticato: verrà chiesto al prossimo avvio (la configurazione aziendale resta installata).");
        return Ok(());
    }
    match (opt(args, "--role").as_deref(), opt(args, "--mode").as_deref()) {
        (Some("client"), Some("enterprise")) => import_enterprise(args),
        (Some("client"), Some("personal")) => {
            require_admin()?;
            crate::role::set_from_ui(crate::role::Role::Client, Some(crate::role::Mode::Personal))
                .map_err(|e| anyhow::anyhow!(crate::i18n::render_cli(&format!("{e:#}"))))?;
            println!("Kripta configurato per uso personale.");
            Ok(())
        }
        (Some("server"), _) => setup_server(args),
        _ => bail!("uso: kripta setup --role client --mode personal|enterprise [--config file] | --role server --host nome | --replace-config file --fingerprint \"…\" | --status | --reset"),
    }
}

/// `kripta uninstall --check | --purge [--yes] [--force] [--delete-server-data] [--remove-app] [--remove-package]`
///
/// `--check` esce con un codice che somma: 1 = dati del server, 2 = keyfile non esportati,
/// 4 = chiavi di ripristino non consegnate (usato dal disinstallatore di Windows).
pub fn uninstall(args: &[String]) -> Result<()> {
    require_admin()?;
    let c = crate::uninstall::check();
    if flag(args, "--check") {
        let mut code = 0;
        if c.server_data {
            code |= 1;
            println!(
                "Questo computer ospita Kripta Server{}: la disinstallazione cancella l'archivio delle chiavi di ripristino, le chiavi del server e i backup nella cartella predefinita. Fai prima un backup o sposta il server su un'altra macchina.",
                if c.server_organization.is_empty() { String::new() } else { format!(" ({})", c.server_organization) }
            );
        }
        if !c.unprotected_keyfiles.is_empty() {
            code |= 2;
            println!(
                "Ci sono keyfile di unità personali di cui non è mai stata salvata una copia ({} unità). Apri Kripta, collega ogni unità e scegli «Esporta keyfile», poi riprova.",
                c.unprotected_keyfiles.len()
            );
        }
        if c.pending_escrows > 0 {
            code |= 4;
            println!(
                "{} chiavi di ripristino non sono ancora state consegnate al server. Collega il computer alla rete aziendale, apri Kripta e riprova.",
                c.pending_escrows
            );
        }
        std::process::exit(code);
    }
    if !flag(args, "--purge") {
        bail!("uso: kripta uninstall --check | --purge [--yes] [--force] [--delete-server-data]");
    }
    let o = crate::uninstall::Options {
        delete_server_data: flag(args, "--delete-server-data"),
        force: flag(args, "--force"),
        remove_app: flag(args, "--remove-app"),
        remove_package: flag(args, "--remove-package"),
    };
    if !flag(args, "--yes") {
        if !std::io::stdin().is_terminal() {
            bail!("confermare con --yes");
        }
        print!("Rimuovere completamente Kripta e tutte le sue configurazioni da questo computer? [s/N] ");
        use std::io::Write;
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_lowercase().as_str(), "s" | "si" | "sì" | "y" | "yes") {
            bail!("disinstallazione annullata");
        }
    }
    crate::uninstall::purge(&o)?;
    Ok(())
}

/// `kripta service …`
pub fn service(args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("install-helper") => {
            crate::servicectl::install_helper()?;
            println!("Servizio privilegiato di Kripta installato.");
        }
        Some("uninstall-helper") => {
            crate::servicectl::uninstall_helper()?;
            println!("Servizio privilegiato di Kripta rimosso.");
        }
        _ => bail!("uso: kripta service install-helper|uninstall-helper"),
    }
    Ok(())
}

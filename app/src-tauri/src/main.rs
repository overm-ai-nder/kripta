#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[macro_use]
mod i18n;
mod kit;
mod appupdate;
mod autostart;
mod cli;
mod commands;
mod company;
mod config;
mod devices;
mod engine;
mod escrow_client;
mod fido;
mod helper;
mod hidepart;
mod languages;
mod partition;
mod protect;
mod protocol;
mod rawio;
mod role;
mod scan;
mod secstore;
mod servicectl;
mod uninstall;
mod util;
mod vcsetup;
mod veracrypt;

use commands::AppState;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;
use std::time::Duration;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, WindowEvent};

fn main() {
    // Più librerie usano rustls: ring come fornitore crittografico unico del processo.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--version") {
        cli::attach_console();
        println!("{}", env!("CARGO_PKG_VERSION"));
        return;
    }
    // Riga di comando (Help Desk, installer, server senza interfaccia).
    if let Some(cmd @ ("setup" | "service" | "server" | "uninstall" | "update")) = args.get(1).map(String::as_str) {
        cli::attach_console();
        let rest = args[2..].to_vec();
        let r = match cmd {
            "setup" => cli::setup(&rest),
            "service" => cli::service(&rest),
            "uninstall" => cli::uninstall(&rest),
            "update" => appupdate::cli(&rest),
            _ => kripta_escrow::run_cli(rest, &["server"]),
        };
        if let Err(e) = r {
            eprintln!("Errore: {}", i18n::render_cli(&format!("{e:#}")));
            std::process::exit(1);
        }
        return;
    }
    #[cfg(windows)]
    if args.get(1).map(String::as_str) == Some("--service") {
        if let Err(e) = servicectl::win::run() {
            eprintln!("{e:#}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(unix)]
    {
        if args.get(1).map(String::as_str) == Some("--helper-connect") && args.len() >= 4 {
            if let Err(e) = helper::unix::helper_connect(&args[2], &args[3], args.get(4).map(String::as_str) == Some("--disclaimed")) {
                eprintln!("{e:#}");
                std::process::exit(1);
            }
            return;
        }
        if args.get(1).map(String::as_str) == Some("--service") {
            if let Err(e) = helper::unix::service() {
                eprintln!("{e:#}");
                std::process::exit(1);
            }
            return;
        }
    }
    // Riavvio dopo un aggiornamento: la copia precedente deve prima uscire.
    appupdate::wait_previous(&args);
    let start_hidden = args.iter().any(|a| a == "--background") || args.iter().any(|a| a == "--after-update");
    run_gui(start_hidden);
}

pub(crate) fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// Rileva l'inserimento di unità potenzialmente cifrate con Kripta e chiede la password.
fn watcher(app: AppHandle) {
    std::thread::spawn(move || {
        let mut known: Option<HashSet<String>> = None;
        // Punti di montaggio delle unità rimovibili (per il controllo antivirus all'inserimento).
        let mut mounted: Option<HashSet<String>> = None;
        loop {
            if let Ok(disks) = devices::list() {
                // Dischi Time Machine: ignorati secondo il criterio (il backup parte senza interferenze).
                let policy = disks.iter().flat_map(|d| d.targets.iter()).any(|t| t.time_machine).then(|| crate::config::effective_policy().policy);
                let now_mounted: HashMap<String, String> = disks
                    .iter()
                    .flat_map(|d| d.targets.iter())
                    .filter(|t| t.removable)
                    .filter(|t| !policy.as_ref().is_some_and(|p| t.usb_ignored(p)))
                    .flat_map(|t| t.mount_points.iter().map(move |m| (m.clone(), t.display_name())))
                    .collect();
                let keys: HashSet<String> = now_mounted.keys().cloned().collect();
                if let Some(prev) = &mounted {
                    for m in keys.difference(prev) {
                        commands::spawn_scan(&app, m.clone(), now_mounted[m].clone(), "insert");
                    }
                }
                mounted = Some(keys);
                let candidates: HashMap<String, devices::Target> = disks
                    .into_iter()
                    .flat_map(|d| d.targets)
                    .filter(|t| t.maybe_kripta)
                    .map(|t| (t.path.clone(), t))
                    .collect();
                let now: HashSet<String> = candidates.keys().cloned().collect();
                if let Some(prev) = &known {
                    for p in now.difference(prev) {
                        let _ = app.emit("device-inserted", &candidates[p]);
                        show_main(&app);
                    }
                    if prev != &now {
                        // Unità rimosse: dimentica lo stato "sbloccata".
                        let state = app.state::<AppState>();
                        state.unlocked.lock().unwrap().retain(|k, _| now.contains(k));
                        let _ = app.emit("devices-changed", ());
                    }
                }
                known = Some(now);
            }
            std::thread::sleep(Duration::from_secs(3));
        }
    });
}

fn pending_retry(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            commands::sync_policy(&app).await;
            tokio::time::sleep(Duration::from_secs(600)).await;
        }
    });
}

/// A ogni avvio (e poi ogni 24 ore) verifica se esiste una versione di VeraCrypt più recente.
fn update_check(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        // Lascia completare l'avvio e il primo disegno dell'interfaccia.
        tokio::time::sleep(Duration::from_secs(3)).await;
        loop {
            let state = app.state::<AppState>();
            let (enabled, api) = commands::update_check_enabled(&state);
            if enabled {
                commands::refresh_latest(&state, &api).await;
                let _ = app.emit("setup-changed", ());
            }
            tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
        }
    });
}

fn run_gui(start_hidden: bool) {
    tauri::Builder::default()
        // Una sola istanza: rilanciare Kripta (menu Start, Launchpad, file manager) mostra
        // la finestra già attiva invece di avviare una seconda copia con un secondo watcher.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_main(app)))
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            let data_dir = app.path().app_data_dir()?;
            escrow_client::set_state_dir(data_dir.clone());
            let settings_path = app.path().app_config_dir()?.join("settings.json");
            app.manage(AppState {
                pending_dir: data_dir.join("pending-escrow"),
                unlocked: Mutex::new(HashMap::new()),
                busy: AtomicBool::new(false),
                data_dir,
                settings_path,
                latest: Mutex::new(Default::default()),
                tray_items: Mutex::new(Vec::new()),
                app_update: Mutex::new(None),
            });

            // macOS: app da barra dei menu, senza icona nel Dock (come Wi-Fi, Bluetooth, ...).
            // Avviato dal kit di apertura di una chiavetta: app normale (icona nel Dock).
            #[cfg(target_os = "macos")]
            if !kit::kit_mode() {
                app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            }

            // Menu dell'icona (barra dei menu su macOS, area di notifica su Windows e Linux).
            let open = MenuItem::with_id(app, "open", "Apri Kripta", true, None::<&str>)?;
            let encrypt = MenuItem::with_id(app, "encrypt", "Cifra un'unità…", true, None::<&str>)?;
            let partition = MenuItem::with_id(app, "partition", "Suddividi in partizioni…", true, None::<&str>)?;
            let lock_all = MenuItem::with_id(app, "lock_all", "Blocca tutte le unità", true, None::<&str>)?;
            let settings = MenuItem::with_id(app, "settings", "Impostazioni…", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Esci da Kripta", true, None::<&str>)?;
            let sep1 = PredefinedMenuItem::separator(app)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let menu =
                Menu::with_items(app, &[&open, &sep1, &encrypt, &partition, &lock_all, &sep2, &settings, &quit])?;
            // Le voci vengono tradotte dall'interfaccia (comando set_ui_strings).
            *app.state::<AppState>().tray_items.lock().unwrap() = vec![
                ("open".into(), open.clone()),
                ("encrypt".into(), encrypt.clone()),
                ("partition".into(), partition.clone()),
                ("lock_all".into(), lock_all.clone()),
                ("settings".into(), settings.clone()),
                ("quit".into(), quit.clone()),
            ];
            TrayIconBuilder::with_id("kripta")
                .icon(tauri::image::Image::from_bytes(include_bytes!("../icons/tray.png"))?)
                .tooltip("Kripta")
                .menu(&menu)
                // Windows: clic sinistro = apri la finestra, clic destro = menu.
                // macOS e Linux: il menu si apre con il clic (comportamento standard).
                .show_menu_on_left_click(!cfg!(windows))
                .on_tray_icon_event(|tray, ev| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                        if cfg!(windows) {
                            show_main(tray.app_handle());
                        }
                    }
                })
                .on_menu_event(|app, ev| match ev.id.as_ref() {
                    "open" => show_main(app),
                    "quit" => app.exit(0),
                    id @ ("encrypt" | "partition" | "lock_all" | "settings") => {
                        show_main(app);
                        let _ = app.emit("tray-action", id);
                    }
                    _ => {}
                })
                .build(app)?;

            if start_hidden {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
            }
            // Avvio automatico all'accesso: registrato (o aggiornato col percorso attuale
            // dell'app) a ogni avvio, salvo che l'utente l'abbia disattivato.
            // Mai dal kit di apertura: registrerebbe la copia sulla chiavetta di un computer altrui.
            let autostart_on = commands::load_settings(&app.state::<AppState>().settings_path).autostart;
            if !kit::kit_mode() {
                std::thread::spawn(move || {
                    if let Err(err) = autostart::apply(autostart_on) {
                        eprintln!("avvio automatico: {err:#}");
                    }
                });
            }
            watcher(app.handle().clone());
            pending_retry(app.handle().clone());
            update_check(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            // Chiudere la finestra la nasconde: Kripta resta attivo nell'area di notifica
            // per rilevare l'inserimento delle unità cifrate.
            if let WindowEvent::CloseRequested { api, .. } = event {
                if kit::kit_mode() {
                    // Kit di apertura: chiudere la finestra chiude Kripta, ma solo dopo aver chiuso le
                    // aree cifrate (altrimenti la chiavetta verrebbe tolta con il volume aperto).
                    let open = !window.app_handle().state::<AppState>().unlocked.lock().unwrap().is_empty();
                    if open {
                        api.prevent_close();
                        let _ = window.emit("kit-close-blocked", ());
                    } else {
                        window.app_handle().exit(0);
                    }
                    return;
                }
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::status,
            commands::list_devices,
            commands::check_password,
            commands::unlocked,
            commands::encrypt,
            commands::cancel_operation,
            commands::inspect_config_replace,
            commands::replace_config,
            commands::unlock,
            commands::auto_unlock,
            commands::export_keyfile,
            commands::lock,
            commands::recover,
            commands::probe,
            commands::change_password,
            commands::fido_unlock,
            commands::fido_enroll,
            commands::fido_remove,
            commands::fido_devices,
            commands::qr_svg,
            commands::retry_pending,
            commands::open_path,
            commands::open_disk_access_settings,
            commands::partition_options,
            commands::partition,
            commands::get_settings,
            commands::set_settings,
            commands::autostart_status,
            commands::set_ui_strings,
            commands::list_languages,
            commands::install_language,
            commands::remove_language,
            commands::export_language,
            commands::config_info,
            commands::inspect_config,
            commands::import_config,
            commands::setup_status,
            commands::uninstall_check,
            commands::uninstall_start,
            commands::check_updates,
            commands::app_update_status,
            commands::app_update_install,
            commands::app_update_set_auto,
            commands::install_veracrypt,
            commands::set_role,
            commands::setup_server,
            commands::test_storage,
            commands::protection_status,
            commands::set_personal_policy,
            commands::scan_path,
            commands::eject_path,
            commands::server_status,
            commands::open_console,
            commands::save_text_file,
        ])
        .build(tauri::generate_context!())
        .expect("errore durante l'avvio di Kripta")
        .run(|_app, _event| {
            // macOS: se Kripta viene riaperto dal Finder/Launchpad mentre è già attivo,
            // mostra la finestra nascosta.
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = _event {
                show_main(_app);
            }
        });
}

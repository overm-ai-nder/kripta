fn main() {
    // Su Windows l'app gira senza elevazione (asInvoker): accesso raw ai dischi e driver
    // VeraCrypt passano dal servizio KriptaHelper installato dall'installer.
    let mut attrs = tauri_build::Attributes::new();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        attrs = attrs.windows_attributes(
            tauri_build::WindowsAttributes::new().app_manifest(include_str!("kripta.exe.manifest")),
        );
    }
    tauri_build::try_build(attrs).expect("tauri build");
}
